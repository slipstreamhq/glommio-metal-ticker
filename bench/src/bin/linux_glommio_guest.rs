//! Minimal multi-core Linux Glommio (`io_uring`) benchmark server running inside
//! a matching KVM Linux VM for apples-to-apples comparison against the bare-metal
//! UEFI `glommio-metal-ticker` unikernel.
//!
//! Serves:
//! - HTTP/1.1 `:8080` (`GET /health`, `GET /bench/wal?pages=N&qd=Q`, `GET /shutdown`)
//!   with `TCP_NODELAY` and full HTTP/1.1 keep-alive across all cores (`SO_REUSEPORT`).
//! - TLS 1.3 `:8443` (`rustls` + `ring` SIMD AES-NI/AVX2) with keep-alive.
//! - UDP `:9000` (`PING` / `QUOTE`) across all cores.
//! - NVMe `journal-core` CRC32C 4 KiB durable WAL writes via Glommio `DmaFile`
//!   (`O_DIRECT` + `fdatasync`) on `/dev/nvme0n1` (or fallback `/tmp/wal.img`).

use std::{
    cell::RefCell,
    collections::HashMap,
    io::{Read as _, Write as _},
    net::SocketAddr,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use futures_lite::{AsyncReadExt as _, AsyncWriteExt as _, future};
use glommio::{
    LocalExecutorPoolBuilder, PoolPlacement,
    io::DmaFile,
    net::{TcpListener, TcpStream, UdpSocket},
};
use journal_core::{DEFAULT_MAX_FRAME_BYTES, encode_event_frame, encode_segment_header};
use quic_core::{
    h3::{decode_qpack_header_block, encode_qpack_header_block},
    varint::{decode_varint, push_varint},
};
use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

const LISTEN_HTTP: &str = "0.0.0.0:8080";
const LISTEN_TLS: &str = "0.0.0.0:8443";
const LISTEN_UDP: &str = "0.0.0.0:9000";
const PAGE_BYTES: usize = 4096;
static BULK_BENCH_PAYLOAD: [u8; 16_384] = [b'G'; 16_384];

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static HTTP_REQS: AtomicU64 = AtomicU64::new(0);
static TLS_REQS: AtomicU64 = AtomicU64::new(0);
static H3_REQS: AtomicU64 = AtomicU64::new(0);
static UDP_REQS: AtomicU64 = AtomicU64::new(0);

#[allow(deprecated)]
fn build_tls_and_quic_configs() -> (Arc<ServerConfig>, Arc<quinn_proto::ServerConfig>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("generate ed25519 key");
    let params = rcgen::CertificateParams::new(vec![
        "glommio-metal-ticker.local".to_string(),
        "127.0.0.1".to_string(),
        "10.0.2.15".to_string(),
    ])
    .expect("cert params");
    let cert = params
        .self_signed(&key_pair)
        .expect("self-signed ed25519 cert");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pkcs8_bytes = key_pair.serialize_der();

    let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 protocol version")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_bytes.clone())),
        )
        .expect("build rustls ServerConfig");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut h3_tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_bytes)),
        )
        .expect("build H3 rustls ServerConfig");
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn_proto::crypto::rustls::QuicServerConfig::try_from(h3_tls)
        .expect("build QuicServerConfig");
    let mut quic_srv = quinn_proto::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut tp = quinn_proto::TransportConfig::default();
    tp.max_concurrent_bidi_streams(128u32.into());
    tp.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    quic_srv.transport_config(Arc::new(tp));

    (Arc::new(cfg), Arc::new(quic_srv))
}

fn parse_query_usize(raw_path: &str, key: &str, default: usize) -> usize {
    let Some((_, qs)) = raw_path.split_once('?') else {
        return default;
    };
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
            && let Ok(n) = v.parse::<usize>()
        {
            return n;
        }
    }
    default
}

fn format_wal_page(seq: u64, dst: &mut [u8]) {
    dst.fill(0);
    let mut frame = Vec::with_capacity(144);
    frame.extend_from_slice(&encode_segment_header());
    let payload = format!("slide={seq}:GLOM=10000:NVDA=9000:AAPL=8000");
    let _ = encode_event_frame(
        "metal-ticker",
        seq,
        seq * 1_000_000,
        payload.as_bytes(),
        DEFAULT_MAX_FRAME_BYTES,
        &mut frame,
    );
    let n = frame.len().min(dst.len());
    dst[..n].copy_from_slice(&frame[..n]);
}

async fn run_wal_bench(
    wal_file: &Rc<RefCell<Option<Rc<DmaFile>>>>,
    pages: usize,
    qd: usize,
) -> String {
    let pages = pages.clamp(1, 512);
    let qd = qd.clamp(1, 128);

    // Lazily open /dev/nvme0n1 with O_DIRECT on Core 0.
    let file = if let Some(existing) = wal_file.borrow().clone() {
        existing
    } else {
        let path = if std::path::Path::new("/dev/nvme0n1").exists() {
            "/dev/nvme0n1"
        } else {
            "/tmp/linux-wal.img"
        };
        let f = if path == "/dev/nvme0n1" {
            glommio::io::OpenOptions::new()
                .read(true)
                .write(true)
                .dma_open(path)
                .await
                .expect("dma_open /dev/nvme0n1")
        } else {
            DmaFile::create(path).await.expect("create fallback wal")
        };
        let rc = Rc::new(f);
        *wal_file.borrow_mut() = Some(Rc::clone(&rc));
        rc
    };

    let t0 = Instant::now();
    let mut written = 0usize;
    let mut seq = 1u64;
    while written < pages {
        let batch = (pages - written).min(qd);
        if batch == 1 {
            let mut buf = file.alloc_dma_buffer(PAGE_BYTES);
            format_wal_page(seq, buf.as_bytes_mut());
            let page_idx = 16 + (written % 512) as u64;
            file.write_at(buf, page_idx * PAGE_BYTES as u64)
                .await
                .expect("dma write_at");
            file.fdatasync().await.expect("fdatasync");
            written += 1;
            seq += 1;
        } else {
            let mut tasks = Vec::with_capacity(batch);
            for i in 0..batch {
                let mut buf = file.alloc_dma_buffer(PAGE_BYTES);
                format_wal_page(seq + i as u64, buf.as_bytes_mut());
                let page_idx = 16 + ((written + i) % 512) as u64;
                tasks.push(file.write_at(buf, page_idx * PAGE_BYTES as u64));
            }
            for fut in tasks {
                fut.await.expect("dma pipelined write_at");
            }
            file.fdatasync().await.expect("group-commit fdatasync");
            written += batch;
            seq += batch as u64;
        }
    }
    let elapsed_us = t0.elapsed().as_micros().max(1) as u64;
    let iops = (pages as u64).saturating_mul(1_000_000) / elapsed_us;
    let avg_us = elapsed_us / pages as u64;
    format!(
        "{{\"engine\":\"linux-glommio-io_uring\",\"pages\":{pages},\"qd\":{qd},\"elapsed_us\":{elapsed_us},\"iops\":{iops},\"avg_us\":{avg_us}}}\n"
    )
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn make_health_body(cores: usize) -> String {
    format!(
        "ok driver=linux-virtio-net io_mode=io_uring net_q=1 tx_csum=true cores={cores} compute_shards={cores} ip=10.0.2.15 port=8080 tls_port=8443 udp_port=9000 tls=true tls_reqs={} udp_rx={} reports=1 wal=1 msix=true\n",
        TLS_REQS.load(Ordering::Relaxed),
        UDP_REQS.load(Ordering::Relaxed),
    )
}

async fn handle_http_conn(
    mut stream: TcpStream,
    cores: usize,
    wal_file: Rc<RefCell<Option<Rc<DmaFile>>>>,
) {
    let _ = stream.set_nodelay(true);
    let mut buf = vec![0u8; 8192];
    let mut filled = 0usize;

    loop {
        while find_header_end(&buf[..filled]).is_none() {
            if filled == buf.len() {
                return;
            }
            match stream.read(&mut buf[filled..]).await {
                Ok(0) | Err(_) => return,
                Ok(n) => filled += n,
            }
        }
        let head_end = find_header_end(&buf[..filled]).unwrap();
        let req_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        buf.copy_within(head_end..filled, 0);
        filled -= head_end;

        let mut lines = req_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let mut want_close = false;
        for l in lines {
            if let Some((k, v)) = l.split_once(':')
                && k.trim().eq_ignore_ascii_case("connection")
                && v.trim().eq_ignore_ascii_case("close")
            {
                want_close = true;
            }
        }

        HTTP_REQS.fetch_add(1, Ordering::Relaxed);
        let (status, ctype, body) = match (method, path) {
            ("GET", "/health") => ("200 OK", "text/plain", make_health_body(cores)),
            ("GET", "/bench/bulk") => {
                let bytes = parse_query_usize(raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                    .clamp(1, BULK_BENCH_PAYLOAD.len());
                let conn_hdr = if want_close { "close" } else { "keep-alive" };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes}\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                if stream.write_all(hdr.as_bytes()).await.is_err()
                    || stream
                        .write_all(&BULK_BENCH_PAYLOAD[..bytes])
                        .await
                        .is_err()
                {
                    return;
                }
                if want_close {
                    let _ = stream.flush().await;
                    return;
                }
                continue;
            }
            ("GET", "/bench/wal") => {
                let pages = parse_query_usize(raw_path, "pages", 128);
                let qd = parse_query_usize(raw_path, "qd", 1);
                let json = run_wal_bench(&wal_file, pages, qd).await;
                ("200 OK", "application/json", json)
            }
            ("GET", "/shutdown") => {
                SHUTDOWN.store(true, Ordering::Release);
                want_close = true;
                ("200 OK", "text/plain", "bye\n".to_string())
            }
            _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
        };

        let conn_hdr = if want_close { "close" } else { "keep-alive" };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        if want_close {
            let _ = stream.flush().await;
            return;
        }
    }
}

async fn handle_tls_conn(mut stream: TcpStream, tls_cfg: Arc<ServerConfig>, cores: usize) {
    let _ = stream.set_nodelay(true);
    let Ok(mut conn) = ServerConnection::new(tls_cfg) else {
        return;
    };
    let mut raw_rx = vec![0u8; 16_384];
    let mut plain_rx = Vec::with_capacity(4096);
    let mut tls_tx = Vec::with_capacity(16_384);

    loop {
        while conn.wants_write() {
            tls_tx.clear();
            if conn.write_tls(&mut tls_tx).is_err() {
                return;
            }
            if !tls_tx.is_empty() && stream.write_all(&tls_tx).await.is_err() {
                return;
            }
        }

        if let Some(head_end) = find_header_end(&plain_rx) {
            let req_str = String::from_utf8_lossy(&plain_rx[..head_end]).into_owned();
            plain_rx.drain(..head_end);
            let mut lines = req_str.split("\r\n");
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let _method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or(raw_path);
            let mut want_close = false;
            for l in lines {
                if let Some((k, v)) = l.split_once(':')
                    && k.trim().eq_ignore_ascii_case("connection")
                    && v.trim().eq_ignore_ascii_case("close")
                {
                    want_close = true;
                }
            }
            TLS_REQS.fetch_add(1, Ordering::Relaxed);
            let conn_hdr = if want_close { "close" } else { "keep-alive" };
            if path == "/bench/bulk" {
                let bytes = parse_query_usize(raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                    .clamp(1, BULK_BENCH_PAYLOAD.len());
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes}\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                if conn.writer().write_all(hdr.as_bytes()).is_err()
                    || conn
                        .writer()
                        .write_all(&BULK_BENCH_PAYLOAD[..bytes])
                        .is_err()
                {
                    return;
                }
            } else {
                let body = make_health_body(cores);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}",
                    body.len()
                );
                if conn.writer().write_all(resp.as_bytes()).is_err() {
                    return;
                }
            }
            if want_close {
                conn.send_close_notify();
            }
            while conn.wants_write() {
                tls_tx.clear();
                if conn.write_tls(&mut tls_tx).is_err() {
                    return;
                }
                if !tls_tx.is_empty() && stream.write_all(&tls_tx).await.is_err() {
                    return;
                }
            }
            if want_close {
                return;
            }
            continue;
        }

        match stream.read(&mut raw_rx).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let mut slice = &raw_rx[..n];
                while !slice.is_empty() {
                    if let Err(e) = conn.read_tls(&mut slice) {
                        eprintln!("[linux-glommio] read_tls err: {e}");
                        return;
                    }
                    if let Err(e) = conn.process_new_packets() {
                        eprintln!("[linux-glommio] tls process err: {e}");
                        return;
                    }
                    let mut tmp = [0u8; 4096];
                    loop {
                        match conn.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(m) => plain_rx.extend_from_slice(&tmp[..m]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) => {
                                eprintln!("[linux-glommio] tls reader err: {e}");
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_h3_request_path(raw: &[u8]) -> Option<String> {
    let mut off = 0usize;
    while off < raw.len() {
        let (fty, n1) = decode_varint(&raw[off..]).ok()?;
        off += n1;
        let (flen, n2) = decode_varint(&raw[off..]).ok()?;
        off += n2;
        let flen = flen as usize;
        if off + flen > raw.len() {
            return None;
        }
        let payload = &raw[off..off + flen];
        off += flen;
        if fty == 0x01 {
            let hdrs = decode_qpack_header_block(payload).ok()?;
            for h in hdrs {
                if h.name == ":path" {
                    return Some(h.value);
                }
            }
        }
    }
    None
}

fn encode_h3_response_frames(ctype: &str, body: &[u8]) -> Vec<u8> {
    let hdr_block = encode_qpack_header_block(&[(":status", "200"), ("content-type", ctype)]);
    let mut out = Vec::with_capacity(hdr_block.len() + body.len() + 16);
    let _ = push_varint(&mut out, 0x01); // HEADERS
    let _ = push_varint(&mut out, hdr_block.len() as u64);
    out.extend_from_slice(&hdr_block);
    let _ = push_varint(&mut out, 0x00); // DATA
    let _ = push_varint(&mut out, body.len() as u64);
    out.extend_from_slice(body);
    out
}

struct QuicConnEntry {
    peer: SocketAddr,
    conn: quinn_proto::Connection,
    ctrl_sent: bool,
    uni_streams: Vec<quinn_proto::StreamId>,
    bidi_rx: HashMap<quinn_proto::StreamId, Vec<u8>>,
}

async fn run_h3_server_shard(
    sock: UdpSocket,
    quic_cfg: Arc<quinn_proto::ServerConfig>,
    cores: usize,
) {
    let mut ep = quinn_proto::Endpoint::new(
        Arc::new(quinn_proto::EndpointConfig::default()),
        Some(quic_cfg),
        false,
        None,
    );
    let mut conns: HashMap<quinn_proto::ConnectionHandle, QuicConnEntry> = HashMap::new();
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = Vec::with_capacity(2048);
    let mut resp_buf = Vec::with_capacity(2048);

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let now = Instant::now();
        let next_dl = conns
            .values_mut()
            .filter_map(|e| e.conn.poll_timeout())
            .min()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(Duration::from_millis(50))
            .clamp(Duration::from_micros(200), Duration::from_millis(50));

        let rx_res = future::or(async { Some(sock.recv_from(&mut rx_buf).await) }, async {
            glommio::timer::sleep(next_dl).await;
            None
        })
        .await;

        let now = Instant::now();
        if let Some(Ok((n, peer))) = rx_res {
            resp_buf.clear();
            if let Some(ev) = ep.handle(
                now,
                peer,
                None,
                None,
                BytesMut::from(&rx_buf[..n]),
                &mut resp_buf,
            ) {
                match ev {
                    quinn_proto::DatagramEvent::NewConnection(inc) => {
                        resp_buf.clear();
                        if let Ok((ch, conn)) = ep.accept(inc, now, &mut resp_buf, None) {
                            conns.insert(
                                ch,
                                QuicConnEntry {
                                    peer,
                                    conn,
                                    ctrl_sent: false,
                                    uni_streams: Vec::new(),
                                    bidi_rx: HashMap::new(),
                                },
                            );
                        }
                    }
                    quinn_proto::DatagramEvent::ConnectionEvent(ch, ce) => {
                        if let Some(entry) = conns.get_mut(&ch) {
                            entry.peer = peer;
                            entry.conn.handle_event(ce);
                        }
                    }
                    quinn_proto::DatagramEvent::Response(tx) => {
                        let _ = sock.send_to(&resp_buf[..tx.size], tx.destination).await;
                    }
                }
            }
        }

        // Drive timers, HTTP/3 streams, and outbound datagrams for all active connections.
        let mut closed = Vec::new();
        for (&ch, entry) in &mut conns {
            entry.conn.handle_timeout(now);
            while let Some(ev) = entry.conn.poll_endpoint_events() {
                if let Some(ce) = ep.handle_event(ch, ev) {
                    entry.conn.handle_event(ce);
                }
            }
            while let Some(_ev) = entry.conn.poll() {}

            if !entry.conn.is_handshaking() && !entry.ctrl_sent {
                entry.ctrl_sent = true;
                if let Some(ctrl) = entry.conn.streams().open(quinn_proto::Dir::Uni) {
                    let _ = entry.conn.send_stream(ctrl).write(&[0x00, 0x04, 0x00]);
                }
            }

            while let Some(u) = entry.conn.streams().accept(quinn_proto::Dir::Uni) {
                entry.uni_streams.push(u);
            }
            for &u in &entry.uni_streams {
                if let Ok(mut chunks) = entry.conn.recv_stream(u).read(true) {
                    while let Ok(Some(_)) = chunks.next(4096) {}
                }
            }

            while let Some(sid) = entry.conn.streams().accept(quinn_proto::Dir::Bi) {
                entry.bidi_rx.entry(sid).or_default();
            }

            let mut done_streams = Vec::new();
            for (&sid, buf) in &mut entry.bidi_rx {
                if let Ok(mut chunks) = entry.conn.recv_stream(sid).read(true) {
                    loop {
                        match chunks.next(4096) {
                            Ok(Some(ch_data)) => buf.extend_from_slice(&ch_data.bytes),
                            Ok(None) => {
                                done_streams.push(sid);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            for sid in done_streams {
                if let Some(req_bytes) = entry.bidi_rx.remove(&sid) {
                    let raw_path = parse_h3_request_path(&req_bytes).unwrap_or_else(|| "/".into());
                    let route = raw_path.split('?').next().unwrap_or(raw_path.as_str());
                    H3_REQS.fetch_add(1, Ordering::Relaxed);
                    let resp_wire = if route == "/bench/bulk" {
                        let bytes = parse_query_usize(&raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                            .clamp(1, BULK_BENCH_PAYLOAD.len());
                        encode_h3_response_frames(
                            "application/octet-stream",
                            &BULK_BENCH_PAYLOAD[..bytes],
                        )
                    } else {
                        let body = make_health_body(cores);
                        encode_h3_response_frames("text/plain", body.as_bytes())
                    };
                    let mut ss = entry.conn.send_stream(sid);
                    let mut off = 0;
                    while off < resp_wire.len() {
                        match ss.write(&resp_wire[off..]) {
                            Ok(w) if w > 0 => off += w,
                            _ => break,
                        }
                    }
                    let _ = ss.finish();
                }
            }

            loop {
                tx_buf.clear();
                let Some(_) = entry.conn.poll_transmit(now, 1, &mut tx_buf) else {
                    break;
                };
                let _ = sock.send_to(&tx_buf, entry.peer).await;
            }

            if entry.conn.is_drained() {
                closed.push(ch);
            }
        }
        for ch in closed {
            conns.remove(&ch);
        }
    }
}

fn main() {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let (tls_cfg, quic_cfg) = build_tls_and_quic_configs();

    let handles = LocalExecutorPoolBuilder::new(PoolPlacement::MaxSpread(cores, None))
        .on_all_shards(move || {
            let tls_cfg = Arc::clone(&tls_cfg);
            let quic_cfg = Arc::clone(&quic_cfg);
            async move {
                let shard_id = glommio::executor().id();
                let wal_file: Rc<RefCell<Option<Rc<DmaFile>>>> = Rc::new(RefCell::new(None));

                let http_listener = TcpListener::bind(LISTEN_HTTP).expect("bind HTTP :8080");
                let tls_listener = TcpListener::bind(LISTEN_TLS).expect("bind TLS :8443");
                let h3_sock = UdpSocket::bind(LISTEN_TLS).expect("bind QUIC/H3 UDP :8443");
                let udp_sock = UdpSocket::bind(LISTEN_UDP).expect("bind UDP :9000");

                if shard_id == 0 {
                    println!(
                        "[linux-glommio] READY http://10.0.2.15:8080/ https://10.0.2.15:8443/ h3://10.0.2.15:8443/ udp://10.0.2.15:9000 (cores={cores}, engine=glommio-io_uring)"
                    );
                }

                // QUIC/HTTP3 UDP :8443 task (`quinn-proto` + `rustls`/`ring` over Glommio io_uring UDP)
                let h3_task = glommio::spawn_local(run_h3_server_shard(h3_sock, quic_cfg, cores));

                // UDP :9000 task
                let udp_task = glommio::spawn_local(async move {
                    let mut buf = [0u8; 2048];
                    let pong = format!(
                        "PONG core={shard_id} driver=linux-virtio-net io_mode=io_uring tx_csum=true\n"
                    );
                    let quote = format!(
                        "QUOTE leader=GLOM vol=10000 vwap_cents=99900 reports=1 core={shard_id}\n"
                    );
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        match udp_sock.recv_from(&mut buf).await {
                            Ok((n, peer)) => {
                                UDP_REQS.fetch_add(1, Ordering::Relaxed);
                                let req = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                                let reply = if req.eq_ignore_ascii_case("PING") {
                                    pong.as_bytes()
                                } else {
                                    quote.as_bytes()
                                };
                                let _ = udp_sock.send_to(reply, peer).await;
                            }
                            Err(_) => break,
                        }
                    }
                });

                // TLS :8443 accept loop
                let tls_task = glommio::spawn_local(async move {
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        match tls_listener.accept().await {
                            Ok(stream) => {
                                let cfg = Arc::clone(&tls_cfg);
                                glommio::spawn_local(handle_tls_conn(stream, cfg, cores)).detach();
                            }
                            Err(_) => break,
                        }
                    }
                });

                // HTTP :8080 accept loop + shutdown monitor
                let wal_ref = Rc::clone(&wal_file);
                let http_task = glommio::spawn_local(async move {
                    while !SHUTDOWN.load(Ordering::Relaxed) {
                        match http_listener.accept().await {
                            Ok(stream) => {
                                let wf = Rc::clone(&wal_ref);
                                glommio::spawn_local(handle_http_conn(stream, cores, wf)).detach();
                            }
                            Err(_) => break,
                        }
                    }
                });

                while !SHUTDOWN.load(Ordering::Acquire) {
                    glommio::timer::sleep(std::time::Duration::from_millis(50)).await;
                }
                glommio::timer::sleep(std::time::Duration::from_millis(50)).await;
                drop((udp_task, h3_task, tls_task, http_task));
                if shard_id == 0 {
                    println!(
                        "[linux-glommio] shutdown summary: cores={cores}, http_reqs={}, tls_reqs={}, h3_reqs={}, udp_rx={}",
                        HTTP_REQS.load(Ordering::Relaxed),
                        TLS_REQS.load(Ordering::Relaxed),
                        H3_REQS.load(Ordering::Relaxed),
                        UDP_REQS.load(Ordering::Relaxed),
                    );
                    std::process::exit(0);
                }
            }
        })
        .expect("spawn Glommio executor pool");

    for h in handles.join_all() {
        let _ = h;
    }
}
