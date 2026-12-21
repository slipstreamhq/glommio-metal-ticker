//! Pure-Rust multi-threaded KVM benchmark load generator comparing bare-metal
//! UEFI `glommio-metal-ticker` against a matching Linux Glommio (`io_uring`) VM.

use std::{
    io::Write as _,
    net::{TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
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
