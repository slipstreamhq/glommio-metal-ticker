//! Pure-Rust multi-threaded KVM benchmark load generator comparing bare-metal
//! UEFI `glommio-metal-ticker` against a matching Linux Glommio (`io_uring`) VM.

use std::{
    io::Write as _,
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use bytes::BytesMut;
use quic_core::{
    h3::{decode_qpack_header_block, encode_qpack_header_block},
    varint::{decode_varint, push_varint},
};
use rustls::{
    ClientConfig, ClientConnection, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};

#[derive(Debug)]
struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

struct Stats {
    count: usize,
    elapsed_s: f64,
    rps: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    p999_us: u64,
    reconnects: u64,
}

fn summarize(mut samples_us: Vec<u64>, elapsed: Duration, reconnects: u64) -> Stats {
    samples_us.sort_unstable();
    let count = samples_us.len();
    let pct = |p: f64| -> u64 {
        if count == 0 {
            return 0;
        }
        let idx = ((count as f64) * p).min((count - 1) as f64) as usize;
        samples_us[idx]
    };
    let elapsed_s = elapsed.as_secs_f64().max(1e-9);
    Stats {
        count,
        elapsed_s,
        rps: (count as f64) / elapsed_s,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        p999_us: pct(0.999),
        reconnects,
    }
}

fn read_http_response(stream: &mut impl std::io::Read, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    buf.clear();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof reading headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..head_end]).unwrap_or("");
    if !head.starts_with("HTTP/1.1 200 OK") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "unexpected HTTP status: {}",
                head.lines().next().unwrap_or("")
            ),
        ));
    }
    let mut content_len = 0usize;
    let mut server_closed = false;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("connection")
                && v.trim().eq_ignore_ascii_case("close")
            {
                server_closed = true;
            }
        }
    }
    let total = head_end + content_len;
    while buf.len() < total {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof reading body",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(!server_closed)
}

fn bench_http(host: &str, port: u16, conc: usize, total_reqs: usize, keep_alive: bool) -> Stats {
    let addr = format!("{host}:{port}");
    let req = if keep_alive {
        format!("GET /health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: keep-alive\r\n\r\n")
    } else {
        format!("GET /health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
    };
    let req_bytes = Arc::new(req.into_bytes());
    let per_worker = total_reqs / conc.max(1);
    let reconnects = Arc::new(AtomicU64::new(0));

    let t0 = Instant::now();
    let mut threads = Vec::with_capacity(conc);
    for _ in 0..conc {
        let addr = addr.clone();
        let req_bytes = Arc::clone(&req_bytes);
        let reconnects = Arc::clone(&reconnects);
        threads.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(per_worker);
            let mut buf = Vec::with_capacity(4096);
            let mut conn: Option<TcpStream> = None;

            for _ in 0..per_worker {
                let s0 = Instant::now();
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    if conn.is_none() {
                        match TcpStream::connect(&addr) {
                            Ok(s) => {
                                let _ = s.set_nodelay(true);
                                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                conn = Some(s);
                            }
                            Err(_) if attempts < 32 => {
                                thread::sleep(Duration::from_millis(2));
                                continue;
                            }
                            Err(e) => panic!("connect failed: {e}"),
                        }
                    }
                    let s = conn.as_mut().unwrap();
                    if s.write_all(&req_bytes).is_ok()
                        && let Ok(keep) = read_http_response(s, &mut buf)
                    {
                        if !keep || !keep_alive {
                            conn = None;
                            if keep_alive {
                                reconnects.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        break;
                    }
                    conn = None;
                    reconnects.fetch_add(1, Ordering::Relaxed);
                    if attempts >= 32 {
                        panic!("HTTP request failed after 32 attempts");
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                lats.push(s0.elapsed().as_micros() as u64);
            }
            lats
        }));
    }

    let mut all = Vec::with_capacity(total_reqs);
    for t in threads {
        all.extend(t.join().unwrap());
    }
    summarize(all, t0.elapsed(), reconnects.load(Ordering::Relaxed))
}

#[allow(deprecated)]
fn build_tls_client_cfg() -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth(),
    )
}

fn bench_tls_handshakes(host: &str, port: u16, count: usize) -> Stats {
    let cfg = build_tls_client_cfg();
    let addr = format!("{host}:{port}");
    let req =
        "GET /health HTTP/1.1\r\nHost: glommio-metal-ticker.local\r\nConnection: close\r\n\r\n";
    let mut lats = Vec::with_capacity(count);
    let mut buf = Vec::with_capacity(4096);

    let t0 = Instant::now();
    for _ in 0..count {
        let s0 = Instant::now();
        let tcp = TcpStream::connect(&addr).expect("tls connect");
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let sn = ServerName::try_from("glommio-metal-ticker.local").unwrap();
        let client = ClientConnection::new(Arc::clone(&cfg), sn).unwrap();
        let mut tls = StreamOwned::new(client, tcp);
        tls.write_all(req.as_bytes()).expect("tls write");
        let _ = read_http_response(&mut tls, &mut buf).expect("tls read");
        lats.push(s0.elapsed().as_micros() as u64);
    }
    summarize(lats, t0.elapsed(), 0)
}

fn bench_tls_keepalive_path(
    host: &str,
    port: u16,
    path: &str,
    conc: usize,
    total_reqs: usize,
    expected_min_body: usize,
) -> (Stats, String) {
    let cfg = build_tls_client_cfg();
    let addr = format!("{host}:{port}");
    let req = Arc::new(
        format!(
            "GET {path} HTTP/1.1\r\nHost: glommio-metal-ticker.local\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes(),
    );
    let per_worker = total_reqs / conc.max(1);
    let reconnects = Arc::new(AtomicU64::new(0));
    let cipher_out = Arc::new(std::sync::Mutex::new(String::new()));

    let t0 = Instant::now();
    let mut threads = Vec::with_capacity(conc);
    for _ in 0..conc {
        let cfg = Arc::clone(&cfg);
        let addr = addr.clone();
        let req = Arc::clone(&req);
        let reconnects = Arc::clone(&reconnects);
        let cipher_out = Arc::clone(&cipher_out);
        threads.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(per_worker);
            let mut buf = Vec::with_capacity(expected_min_body + 1024);
            let mut stream: Option<StreamOwned<ClientConnection, TcpStream>> = None;

            for _ in 0..per_worker {
                let s0 = Instant::now();
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    if stream.is_none() {
                        match TcpStream::connect(&addr) {
                            Ok(tcp) => {
                                let _ = tcp.set_nodelay(true);
                                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                                let sn =
                                    ServerName::try_from("glommio-metal-ticker.local").unwrap();
                                let client = ClientConnection::new(Arc::clone(&cfg), sn).unwrap();
                                stream = Some(StreamOwned::new(client, tcp));
                            }
                            Err(_) if attempts < 32 => {
                                thread::sleep(Duration::from_millis(2));
                                continue;
                            }
                            Err(e) => panic!("tls ka connect failed: {e}"),
                        }
                    }
                    let s = stream.as_mut().unwrap();
                    if s.write_all(&req).is_ok()
                        && let Ok(keep) = read_http_response(s, &mut buf)
                    {
                        assert!(
                            buf.len() >= expected_min_body,
                            "short TLS response ({} < {expected_min_body})",
                            buf.len()
                        );
                        if let Ok(mut guard) = cipher_out.lock()
                            && guard.is_empty()
                            && let Some(cs) = s.conn.negotiated_cipher_suite()
                        {
                            *guard = format!("{:?}", cs.suite());
                        }
                        if !keep {
                            stream = None;
                            reconnects.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    stream = None;
                    reconnects.fetch_add(1, Ordering::Relaxed);
                    if attempts >= 32 {
                        panic!("TLS keep-alive request failed after 32 attempts");
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                lats.push(s0.elapsed().as_micros() as u64);
            }
            lats
        }));
    }

    let mut all = Vec::with_capacity(total_reqs);
    for t in threads {
        all.extend(t.join().unwrap());
    }
    let stats = summarize(all, t0.elapsed(), reconnects.load(Ordering::Relaxed));
    let cipher = cipher_out.lock().unwrap().clone();
    (stats, cipher)
}

fn bench_udp(host: &str, port: u16, conc: usize, total_reqs: usize) -> Stats {
    let addr = format!("{host}:{port}");
    let per_worker = total_reqs / conc.max(1);
    let t0 = Instant::now();
    let mut threads = Vec::with_capacity(conc);
    for _ in 0..conc {
        let addr = addr.clone();
        threads.push(thread::spawn(move || {
            let sock = UdpSocket::bind("0.0.0.0:0").expect("udp bind");
            sock.connect(&addr).expect("udp connect");
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = [0u8; 2048];
            let mut lats = Vec::with_capacity(per_worker);
            for _ in 0..per_worker {
                let s0 = Instant::now();
                sock.send(b"PING\n").expect("udp send");
                let n = sock.recv(&mut buf).expect("udp recv");
                assert!(buf[..n].starts_with(b"PONG "));
                lats.push(s0.elapsed().as_micros() as u64);
            }
            lats
        }));
    }
    let mut all = Vec::with_capacity(total_reqs);
    for t in threads {
        all.extend(t.join().unwrap());
    }
    summarize(all, t0.elapsed(), 0)
}

#[allow(deprecated)]
fn build_h3_quinn_client_cfg() -> quinn_proto::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cli = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerify))
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls_cli)
        .expect("quinn client crypto");
    let mut cfg = quinn_proto::ClientConfig::new(Arc::new(quic_crypto));
    let mut tp = quinn_proto::TransportConfig::default();
    tp.max_concurrent_bidi_streams(128u32.into());
    tp.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    cfg.transport_config(Arc::new(tp));
    cfg
}

fn encode_h3_request_frame(path: &str) -> Vec<u8> {
    let hdr_block = encode_qpack_header_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "glommio-metal-ticker.local:8443"),
        (":path", path),
    ]);
    let mut out = Vec::with_capacity(hdr_block.len() + 8);
    let _ = push_varint(&mut out, 0x01); // H3 HEADERS
    let _ = push_varint(&mut out, hdr_block.len() as u64);
    out.extend_from_slice(&hdr_block);
    out
}

fn decode_h3_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut off = 0usize;
    let mut status = 0u16;
    let mut body = Vec::new();
    while off < raw.len() {
        let (fty, n1) = decode_varint(&raw[off..]).map_err(|e| format!("h3 fty: {e:?}"))?;
        off += n1;
        let (flen, n2) = decode_varint(&raw[off..]).map_err(|e| format!("h3 flen: {e:?}"))?;
        off += n2;
        let flen = flen as usize;
        if off + flen > raw.len() {
            return Err(format!(
                "truncated h3 frame {fty} ({flen} > {})",
                raw.len() - off
            ));
        }
        let payload = &raw[off..off + flen];
        off += flen;
        match fty {
            0x01 => {
                let hdrs = decode_qpack_header_block(payload)
                    .map_err(|e| format!("qpack decode: {e:?}"))?;
                for h in hdrs {
                    if h.name == ":status" {
                        status = h.value.parse().unwrap_or(0);
                    }
                }
            }
            0x00 => body.extend_from_slice(payload),
            _ => {}
        }
    }
    Ok((status, body))
}

struct H3Client {
    sock: UdpSocket,
    ep: quinn_proto::Endpoint,
    ch: quinn_proto::ConnectionHandle,
    conn: quinn_proto::Connection,
    remote: SocketAddr,
    tx_buf: Vec<u8>,
    rx_buf: [u8; 2048],
    uni_streams: Vec<quinn_proto::StreamId>,
}

impl H3Client {
    fn connect(remote: SocketAddr) -> Result<Self, String> {
        let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {e}"))?;
        sock.connect(remote)
            .map_err(|e| format!("udp connect: {e}"))?;
        let mut ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            false,
            None,
        );
        let cfg = build_h3_quinn_client_cfg();
        let (ch, conn) = ep
            .connect(Instant::now(), cfg, remote, "glommio-metal-ticker.local")
            .map_err(|e| format!("quinn connect: {e}"))?;
        let mut cli = Self {
            sock,
            ep,
            ch,
            conn,
            remote,
            tx_buf: Vec::with_capacity(2048),
            rx_buf: [0u8; 2048],
            uni_streams: Vec::new(),
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        while cli.conn.is_handshaking() {
            if Instant::now() > deadline {
                return Err("QUIC handshake timed out".into());
            }
            cli.step_io()?;
        }

        // Open HTTP/3 client control stream (type=0x00, empty SETTINGS frame 0x04,0x00).
        if let Some(ctrl) = cli.conn.streams().open(quinn_proto::Dir::Uni) {
            let _ = cli.conn.send_stream(ctrl).write(&[0x00, 0x04, 0x00]);
        }
        cli.flush_tx()?;
        Ok(cli)
    }

    fn flush_tx(&mut self) -> Result<(), String> {
        let now = Instant::now();
        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.ep.handle_event(self.ch, ev) {
                self.conn.handle_event(ce);
            }
        }
        while let Some(_ev) = self.conn.poll() {}
        loop {
            self.tx_buf.clear();
            let Some(_) = self.conn.poll_transmit(now, 1, &mut self.tx_buf) else {
                break;
            };
            self.sock
                .send(&self.tx_buf)
                .map_err(|e| format!("udp send: {e}"))?;
        }
        Ok(())
    }

    fn step_io(&mut self) -> Result<(), String> {
        self.flush_tx()?;
        let now = Instant::now();
        let wait = self
            .conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(Duration::from_millis(20))
            .clamp(Duration::from_micros(200), Duration::from_millis(20));
        let _ = self.sock.set_read_timeout(Some(wait));
        match self.sock.recv(&mut self.rx_buf) {
            Ok(n) => {
                let rx_now = Instant::now();
                let mut resp = Vec::new();
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = self.ep.handle(
                    rx_now,
                    self.remote,
                    None,
                    None,
                    BytesMut::from(&self.rx_buf[..n]),
                    &mut resp,
                ) {
                    self.conn.handle_event(ce);
                }
                // Drain any additional buffered UDP datagrams non-blocking.
                let _ = self.sock.set_nonblocking(true);
                while let Ok(m) = self.sock.recv(&mut self.rx_buf) {
                    let rx_now = Instant::now();
                    resp.clear();
                    if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                        self.ep.handle(
                            rx_now,
                            self.remote,
                            None,
                            None,
                            BytesMut::from(&self.rx_buf[..m]),
                            &mut resp,
                        )
                    {
                        self.conn.handle_event(ce);
                    }
                }
                let _ = self.sock.set_nonblocking(false);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                self.conn.handle_timeout(Instant::now());
            }
            Err(e) => return Err(format!("udp recv: {e}")),
        }
        self.flush_tx()?;
        // Drain server uni streams (control / QPACK) so receive windows stay open.
        while let Some(u) = self.conn.streams().accept(quinn_proto::Dir::Uni) {
            self.uni_streams.push(u);
        }
        for &u in &self.uni_streams {
            if let Ok(mut chunks) = self.conn.recv_stream(u).read(true) {
                while let Ok(Some(_)) = chunks.next(4096) {}
            }
        }
        Ok(())
    }

    fn get(&mut self, req_frame: &[u8]) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let sid = loop {
            if let Some(id) = self.conn.streams().open(quinn_proto::Dir::Bi) {
                break id;
            }
            if Instant::now() > deadline {
                return Err("timed out waiting for MAX_STREAMS".into());
            }
            self.step_io()?;
        };
        {
            let mut ss = self.conn.send_stream(sid);
            let mut off = 0;
            while off < req_frame.len() {
                off += ss
                    .write(&req_frame[off..])
                    .map_err(|e| format!("h3 write: {e}"))?;
            }
            ss.finish().map_err(|e| format!("h3 finish: {e}"))?;
        }
        self.flush_tx()?;

        let mut raw_resp = Vec::with_capacity(1024);
        loop {
            let mut finished = false;
            if let Ok(mut chunks) = self.conn.recv_stream(sid).read(true) {
                loop {
                    match chunks.next(8192) {
                        Ok(Some(ch)) => raw_resp.extend_from_slice(&ch.bytes),
                        Ok(None) => {
                            finished = true;
                            break;
                        }
                        Err(quinn_proto::ReadError::Blocked) => break,
                        Err(e) => return Err(format!("h3 read: {e}")),
                    }
                }
            }
            if finished {
                break;
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "h3 response timed out (got {} bytes on {sid:?})",
                    raw_resp.len()
                ));
            }
            self.step_io()?;
        }
        let (status, body) = decode_h3_response(&raw_resp)?;
        if status != 200 {
            return Err(format!("unexpected H3 status {status}"));
        }
        Ok(body)
    }

    fn close(mut self) {
        self.conn.close(
            Instant::now(),
            0u32.into(),
            bytes::Bytes::from_static(b"done"),
        );
        let _ = self.flush_tx();
    }
}

fn bench_h3_handshakes(host: &str, port: u16, count: usize) -> Stats {
    let remote: SocketAddr = format!("{host}:{port}").parse().expect("h3 SocketAddr");
    let req = encode_h3_request_frame("/health");
    let mut lats = Vec::with_capacity(count);
    let t0 = Instant::now();
    for _ in 0..count {
        let s0 = Instant::now();
        let mut cli = H3Client::connect(remote).expect("h3 handshake connect");
        let body = cli.get(&req).expect("h3 handshake GET /health");
        assert!(body.len() >= 32, "short H3 /health: {}", body.len());
        lats.push(s0.elapsed().as_micros() as u64);
        cli.close();
    }
    summarize(lats, t0.elapsed(), 0)
}

fn bench_h3_keepalive_path(
    host: &str,
    port: u16,
    path: &str,
    conc: usize,
    total_reqs: usize,
    expected_min_body: usize,
) -> Stats {
    let remote: SocketAddr = format!("{host}:{port}").parse().expect("h3 SocketAddr");
    let req = Arc::new(encode_h3_request_frame(path));
    let per_worker = total_reqs / conc.max(1);
    let reconnects = Arc::new(AtomicU64::new(0));

    let t0 = Instant::now();
    let mut threads = Vec::with_capacity(conc);
    for _ in 0..conc {
        let req = Arc::clone(&req);
        let reconnects = Arc::clone(&reconnects);
        threads.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(per_worker);
            let mut cli = H3Client::connect(remote).expect("h3 ka connect");
            for _ in 0..per_worker {
                let s0 = Instant::now();
                let body = match cli.get(&req) {
                    Ok(b) => b,
                    Err(_) => {
                        reconnects.fetch_add(1, Ordering::Relaxed);
                        cli = H3Client::connect(remote).expect("h3 ka reconnect");
                        cli.get(&req).expect("h3 ka retry GET")
                    }
                };
                assert!(
                    body.len() >= expected_min_body,
                    "short H3 body ({} < {expected_min_body})",
                    body.len()
                );
                lats.push(s0.elapsed().as_micros() as u64);
            }
            cli.close();
            lats
        }));
    }

    let mut all = Vec::with_capacity(total_reqs);
    for t in threads {
        all.extend(t.join().unwrap());
    }
    summarize(all, t0.elapsed(), reconnects.load(Ordering::Relaxed))
}

fn http_get_body(host: &str, port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(format!("{host}:{port}")).expect("wal bench connect");
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("wal bench write");
    let mut buf = Vec::with_capacity(4096);
    let _ = read_http_response(&mut s, &mut buf).expect("wal bench read");
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    String::from_utf8_lossy(&buf[head_end..]).trim().to_string()
}

fn print_row_bulk(name: &str, s: &Stats, payload_bytes: usize, cipher: &str) {
    let mib_s = ((s.count as f64) * (payload_bytes as f64)) / (s.elapsed_s * 1024.0 * 1024.0);
    println!(
        "{name:<22} | {:>10.1} rps | {:>7.1} MiB/s | p50={:>5}us | p95={:>5}us | p99={:>5}us | n={} ({:.2}s, re={}, {cipher})",
        s.rps, mib_s, s.p50_us, s.p95_us, s.p99_us, s.count, s.elapsed_s, s.reconnects
    );
}

fn print_row(name: &str, s: &Stats) {
    println!(
        "{name:<22} | {:>10.1} rps | p50={:>5}us | p95={:>5}us | p99={:>5}us | p99.9={:>6}us | n={} ({:.2}s, re={})",
        s.rps, s.p50_us, s.p95_us, s.p99_us, s.p999_us, s.count, s.elapsed_s, s.reconnects
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: loadgen <label> <http_port> <tls_port> <udp_port> [host_ip]");
        std::process::exit(2);
    }
    let label = &args[1];
    let http_port: u16 = args[2].parse().expect("http_port");
    let tls_port: u16 = args[3].parse().expect("tls_port");
    let udp_port: u16 = args[4].parse().expect("udp_port");
    let host = args.get(5).map_or("127.0.0.1", String::as_str);
    let h3_port: u16 = args
        .get(6)
        .map_or(tls_port, |s| s.parse().expect("h3_port"));

    println!("=== KVM Benchmark: {label} ===");
    // Warmup
    let _ = bench_http(host, http_port, 1, 50, true);
    let _ = bench_udp(host, udp_port, 1, 50);

    let h_close_1 = bench_http(host, http_port, 1, 1000, false);
    print_row("http_close_c1", &h_close_1);
    let h_close_4 = bench_http(host, http_port, 4, 2000, false);
    print_row("http_close_c4", &h_close_4);
    let h_ka_1 = bench_http(host, http_port, 1, 4000, true);
    print_row("http_keepalive_c1", &h_ka_1);
    let h_ka_4 = bench_http(host, http_port, 4, 8000, true);
    print_row("http_keepalive_c4", &h_ka_4);
    let h_ka_16 = bench_http(host, http_port, 16, 8000, true);
    print_row("http_keepalive_c16", &h_ka_16);

    let tls_hs = bench_tls_handshakes(host, tls_port, 40);
    print_row("tls13_handshake_c1", &tls_hs);
    let (tls_ka, tls_cipher) = bench_tls_keepalive_path(host, tls_port, "/health", 1, 400, 64);
    print_row("tls13_keepalive_c1", &tls_ka);
    let (tls_ka_c4, _) = bench_tls_keepalive_path(host, tls_port, "/health", 4, 800, 64);
    print_row("tls13_keepalive_c4", &tls_ka_c4);
    let (tls_bulk_c1, _) =
        bench_tls_keepalive_path(host, tls_port, "/bench/bulk?bytes=16384", 1, 400, 16_384);
    print_row_bulk("tls13_bulk_16k_c1", &tls_bulk_c1, 16_384, &tls_cipher);
    let (tls_bulk_c4, _) =
        bench_tls_keepalive_path(host, tls_port, "/bench/bulk?bytes=16384", 4, 800, 16_384);
    print_row_bulk("tls13_bulk_16k_c4", &tls_bulk_c4, 16_384, &tls_cipher);

    let h3_hs = bench_h3_handshakes(host, h3_port, 40);
    print_row("h3_handshake_c1", &h3_hs);
    let h3_ka_c1 = bench_h3_keepalive_path(host, h3_port, "/health", 1, 400, 32);
    print_row("h3_keepalive_c1", &h3_ka_c1);
    let h3_ka_c4 = bench_h3_keepalive_path(host, h3_port, "/health", 4, 800, 32);
    print_row("h3_keepalive_c4", &h3_ka_c4);
    let h3_bulk_c1 =
        bench_h3_keepalive_path(host, h3_port, "/bench/bulk?bytes=16384", 1, 400, 16_384);
    print_row_bulk("h3_bulk_16k_c1", &h3_bulk_c1, 16_384, "QUICv1/h3");
    let h3_bulk_c4 =
        bench_h3_keepalive_path(host, h3_port, "/bench/bulk?bytes=16384", 4, 800, 16_384);
    print_row_bulk("h3_bulk_16k_c4", &h3_bulk_c4, 16_384, "QUICv1/h3");

    let u_seq = bench_udp(host, udp_port, 1, 3000);
    print_row("udp_ping_c1", &u_seq);
    let u_c4 = bench_udp(host, udp_port, 4, 8000);
    print_row("udp_ping_c4", &u_c4);

    let wal_qd1 = http_get_body(host, http_port, "/bench/wal?pages=128&qd=1");
    println!("wal_nvme_qd1           | {wal_qd1}");
    let wal_qd32 = http_get_body(host, http_port, "/bench/wal?pages=256&qd=32");
    println!("wal_nvme_qd32          | {wal_qd32}");
    let wal_qd32_fua = http_get_body(host, http_port, "/bench/wal?pages=256&qd=32&mode=fua");
    println!("wal_nvme_qd32_fua      | {wal_qd32_fua}");
    let wal_qd64 = http_get_body(host, http_port, "/bench/wal?pages=256&qd=64");
    println!("wal_nvme_qd64          | {wal_qd64}");
}
