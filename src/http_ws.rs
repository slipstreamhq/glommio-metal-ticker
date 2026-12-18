//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` multi-connection
//! HTTP/1.1 + HTTPS (TLS 1.3) + RFC 6455 WebSocket (WS/WSS) server over
//! [`smoltcp`] TCP sockets, [`glommio_metal_drivers::MetalTlsSession`], and
//! [`ws_core`], with Slowloris and idle connection timeout eviction.

#![forbid(unsafe_code)]

use alloc::{format, sync::Arc, vec, vec::Vec};

use bytes::BytesMut;
use glommio_metal_drivers::{ConnTimeoutConfig, MetalTlsSession, rustls::ServerConfig};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::tcp::{self, State as TcpState},
};
use ws_core::{
    OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT, decode_ws_frame, encode_ws_frame,
    find_http_header_end, validate_client_handshake_headers,
};

use crate::ticker::{TradeEvent, parse_trade_json};

/// Embedded dashboard HTML (`GET /`).
pub const INDEX_HTML: &str = include_str!("../static/index.html");
/// Embedded dashboard stylesheet (`GET /style.css`).
pub const STYLE_CSS: &str = include_str!("../static/style.css");
/// Embedded dashboard frontend script (`GET /app.js`).
pub const APP_JS: &str = include_str!("../static/app.js");

/// Number of concurrent plaintext HTTP/WS TCP slots listening on [`LISTEN_PORT`].
pub const NUM_HTTP_SLOTS: usize = 6;
/// Number of concurrent TLS 1.3 HTTPS/WSS TCP slots listening on [`TLS_LISTEN_PORT`].
pub const NUM_TLS_SLOTS: usize = 4;

/// Plaintext HTTP/WebSocket listening port.
pub const LISTEN_PORT: u16 = 8080;
/// TLS 1.3 HTTPS/WSS listening port.
pub const TLS_LISTEN_PORT: u16 = 8443;

const TCP_RX_BUF_BYTES: usize = 8192;
const TCP_TX_BUF_BYTES: usize = 24_576;
const MAX_HTTP_REQ_BYTES: usize = 4096;
const MAX_WS_TX_BACKLOG: usize = 32_768;

/// Side-effect returned from handling an HTTP/HTTPS/WS tick.
#[derive(Debug, Default)]
pub struct HttpTickEffects {
    /// Trades externally submitted via `POST /api/trade`.
    pub injected_trades: Vec<TradeEvent>,
    /// True if `GET /shutdown` was requested (only active with feature `qemu-exit`).
    pub shutdown_requested: bool,
    /// True if `GET /debug/wx-fault` was requested (only active with feature `qemu-exit`).
    #[cfg(feature = "qemu-exit")]
    pub wx_fault_requested: bool,
    /// Total HTTP/HTTPS requests served during this tick.
    pub requests_served: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnMode {
    /// Reading an HTTP/1.1 request.
    HttpRead,
    /// Streaming an HTTP/1.1 response then closing the TCP/TLS connection.
    HttpWriteClose,
    /// Upgraded RFC 6455 WebSocket (`/ws/live`, plain or over TLS 1.3).
    WebSocket,
}

struct ConnSlot {
    handle: SocketHandle,
    port: u16,
    tls_enabled: bool,
    tls: Option<MetalTlsSession>,
    mode: ConnMode,
    was_active: bool,
    last_activity_ms: u64,
    rx_buf: BytesMut,
    tx_buf: Vec<u8>,
    tx_off: usize,
}

impl ConnSlot {
    fn reset(&mut self) {
        self.tls = None;
        self.mode = ConnMode::HttpRead;
        self.was_active = false;
        self.last_activity_ms = 0;
        self.rx_buf.clear();
        self.tx_buf.clear();
        self.tx_off = 0;
    }
}

/// Multi-connection HTTP/1.1 + TLS 1.3 HTTPS + WebSocket (WS/WSS) server backed
/// by fixed pools of `smoltcp` TCP sockets and idle timeout eviction.
pub struct HttpWsServer {
    slots: Vec<ConnSlot>,
    tls_config: Option<Arc<ServerConfig>>,
    timeouts: ConnTimeoutConfig,
    timed_out_connections: u64,
    total_requests_served: u64,
    tls_requests_served: u64,
}

impl HttpWsServer {
    /// Allocates plaintext TCP slots on [`LISTEN_PORT`] and (when `tls_config`
    /// is `Some`) TLS 1.3 TCP slots on [`TLS_LISTEN_PORT`].
    pub fn new(
        sockets: &mut SocketSet<'_>,
        tls_config: Option<Arc<ServerConfig>>,
        timeouts: ConnTimeoutConfig,
    ) -> Self {
        let total = NUM_HTTP_SLOTS
            + if tls_config.is_some() {
                NUM_TLS_SLOTS
            } else {
                0
            };
        let mut slots = Vec::with_capacity(total);
        for _ in 0..NUM_HTTP_SLOTS {
            slots.push(Self::alloc_slot(sockets, LISTEN_PORT, false));
        }
        if tls_config.is_some() {
            for _ in 0..NUM_TLS_SLOTS {
                slots.push(Self::alloc_slot(sockets, TLS_LISTEN_PORT, true));
            }
        }
        Self {
            slots,
            tls_config,
            timeouts,
            timed_out_connections: 0,
            total_requests_served: 0,
            tls_requests_served: 0,
        }
    }

    fn alloc_slot(sockets: &mut SocketSet<'_>, port: u16, tls_enabled: bool) -> ConnSlot {
        let rx = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_BYTES]);
        let tx = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_BYTES]);
        let mut sock = tcp::Socket::new(rx, tx);
        sock.listen(port).expect("tcp listen");
        let handle = sockets.add(sock);
        ConnSlot {
            handle,
            port,
            tls_enabled,
            tls: None,
            mode: ConnMode::HttpRead,
            was_active: false,
            last_activity_ms: 0,
            rx_buf: BytesMut::with_capacity(1024),
            tx_buf: Vec::new(),
            tx_off: 0,
        }
    }

    /// Returns `true` if the TLS 1.3 listener on [`TLS_LISTEN_PORT`] is enabled.
    #[inline]
    pub const fn tls_enabled(&self) -> bool {
        self.tls_config.is_some()
    }

    /// Returns the number of currently upgraded `/ws/live` WebSocket clients
    /// (across both plaintext WS and TLS 1.3 WSS).
    pub fn ws_client_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.mode == ConnMode::WebSocket)
            .count()
    }

    /// Total connections evicted due to Slowloris, handshake, write-stall, or
    /// WebSocket idle timeouts.
    #[inline]
    pub const fn timed_out_connections(&self) -> u64 {
        self.timed_out_connections
    }

    /// Total HTTP/HTTPS/WS requests served across plaintext and TLS 1.3 listeners.
    #[inline]
    pub const fn total_requests_served(&self) -> u64 {
        self.total_requests_served
    }

    /// Total HTTP/WS requests served over TLS 1.3 (`:8443`).
    #[inline]
    pub const fn tls_requests_served(&self) -> u64 {
        self.tls_requests_served
    }

    /// Broadcasts one RFC 6455 text frame (`ws_json`) to every upgraded `/ws/live`
    /// client (both WS and TLS 1.3 WSS).
    pub fn broadcast_ws_text(&mut self, ws_json: &str) {
        let frame = encode_ws_frame(true, OPCODE_TEXT, None, ws_json.as_bytes());
        for slot in &mut self.slots {
            if slot.mode != ConnMode::WebSocket {
                continue;
            }
            if slot.tx_buf.len().saturating_sub(slot.tx_off) + frame.len() <= MAX_WS_TX_BACKLOG {
                slot.tx_buf.extend_from_slice(&frame);
            }
        }
    }

    /// Advances all HTTP, HTTPS (TLS 1.3), and WebSocket connections, enforcing
    /// idle and Slowloris timeouts.
    #[allow(clippy::too_many_arguments)]
    pub fn poll(
        &mut self,
        sockets: &mut SocketSet<'_>,
        now_ms: u64,
        num_partitions: usize,
        latest_snapshot_json: &str,
        latest_ws_event_json: &str,
        health_line: &str,
        metrics_text: &str,
        last_crash_json: &str,
    ) -> HttpTickEffects {
        let mut effects = HttpTickEffects::default();

        for slot in &mut self.slots {
            let sock = sockets.get_mut::<tcp::Socket<'_>>(slot.handle);

            // Re-arm closed or aborted sockets for fresh incoming connections.
            if !sock.is_open() {
                slot.reset();
                let _ = sock.listen(slot.port);
                continue;
            }

            // Still waiting in LISTEN state; no active client yet.
            if sock.state() == TcpState::Listen {
                slot.was_active = false;
                continue;
            }

            if !slot.was_active {
                slot.was_active = true;
                slot.last_activity_ms = now_ms;
                if slot.tls_enabled
                    && let Some(cfg) = &self.tls_config
                {
                    match MetalTlsSession::new(Arc::clone(cfg)) {
                        Ok(sess) => slot.tls = Some(sess),
                        Err(_) => {
                            sock.abort();
                            slot.reset();
                            continue;
                        }
                    }
                }
            }

            // 1. Read inbound bytes (decrypting via TLS 1.3 when on `:8443`).
            let mut tls_failed = false;
            let mut tls_peer_closed = false;
            if sock.can_recv() {
                let mut tmp = [0u8; 2048];
                while sock.can_recv() {
                    let max_read = if let Some(tls) = &slot.tls {
                        tls.rx_capacity_remaining().min(tmp.len())
                    } else {
                        (MAX_HTTP_REQ_BYTES * 2)
                            .saturating_sub(slot.rx_buf.len())
                            .min(tmp.len())
                    };
                    if max_read == 0 {
                        break;
                    }
                    match sock.recv_slice(&mut tmp[..max_read]) {
                        Ok(0) => break,
                        Ok(n) => {
                            slot.last_activity_ms = now_ms;
                            if let Some(tls) = &mut slot.tls {
                                tls.feed_ciphertext(&tmp[..n]);
                            } else {
                                slot.rx_buf.extend_from_slice(&tmp[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

            if let Some(tls) = &mut slot.tls {
                let mut decrypted = Vec::new();
                match tls.poll(&mut decrypted) {
                    Ok(st) => {
                        if !decrypted.is_empty() {
                            slot.last_activity_ms = now_ms;
                            let avail = (MAX_HTTP_REQ_BYTES * 2).saturating_sub(slot.rx_buf.len());
                            let take = decrypted.len().min(avail);
                            slot.rx_buf.extend_from_slice(&decrypted[..take]);
                        }
                        if st.peer_closed || st.closed {
                            tls_peer_closed = true;
                        }
                    }
                    Err(_) => {
                        tls_failed = true;
                    }
                }
            }

            if tls_failed {
                sock.abort();
                slot.reset();
                continue;
            }

            // 2. Enforce per-phase idle and Slowloris timeouts.
            let idle_ms = now_ms.saturating_sub(slot.last_activity_ms);
            let timed_out = if slot
                .tls
                .as_ref()
                .is_some_and(|t| !t.is_handshake_complete())
            {
                idle_ms >= self.timeouts.tls_handshake_ms
            } else {
                match slot.mode {
                    ConnMode::HttpRead => idle_ms >= self.timeouts.http_header_ms,
                    ConnMode::HttpWriteClose => idle_ms >= self.timeouts.write_stall_ms,
                    ConnMode::WebSocket => idle_ms >= self.timeouts.ws_idle_ms,
                }
            };
            if timed_out {
                self.timed_out_connections = self.timed_out_connections.saturating_add(1);
                sock.abort();
                slot.reset();
                continue;
            }

            // 3. Process HTTP/1.1 or RFC 6455 WebSocket application protocol.
            let prev_reqs = effects.requests_served;
            match slot.mode {
                ConnMode::HttpRead => {
                    if let Some(hdr_end) = find_http_header_end(&slot.rx_buf) {
                        let content_len = {
                            let req_head =
                                core::str::from_utf8(&slot.rx_buf[..hdr_end]).unwrap_or("");
                            parse_content_length(req_head)
                        };
                        let total_needed = hdr_end + content_len;
                        if slot.rx_buf.len() >= total_needed || content_len > MAX_HTTP_REQ_BYTES {
                            let raw = slot.rx_buf.split().freeze();
                            let req_head = core::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
                            let body = if content_len > 0 && raw.len() >= total_needed {
                                core::str::from_utf8(&raw[hdr_end..total_needed]).unwrap_or("")
                            } else {
                                ""
                            };
                            handle_http_request(
                                slot,
                                req_head,
                                body,
                                now_ms,
                                num_partitions,
                                latest_snapshot_json,
                                latest_ws_event_json,
                                health_line,
                                metrics_text,
                                last_crash_json,
                                &mut effects,
                            );
                        }
                    } else if slot.rx_buf.len() >= MAX_HTTP_REQ_BYTES {
                        queue_http_response(
                            slot,
                            "400 Bad Request",
                            "text/plain",
                            b"request header too large\n",
                        );
                        slot.rx_buf.clear();
                    } else if sock.state() == TcpState::CloseWait || tls_peer_closed {
                        sock.close();
                    }
                }
                ConnMode::HttpWriteClose => {}
                ConnMode::WebSocket => {
                    while let Ok(Some(frame)) = decode_ws_frame(&mut slot.rx_buf, true, 4096) {
                        slot.last_activity_ms = now_ms;
                        match frame.opcode {
                            OPCODE_PING => {
                                let pong = encode_ws_frame(true, OPCODE_PONG, None, &frame.payload);
                                slot.tx_buf.extend_from_slice(&pong);
                            }
                            OPCODE_CLOSE => {
                                let close = encode_ws_frame(true, OPCODE_CLOSE, None, &[]);
                                slot.tx_buf.extend_from_slice(&close);
                                slot.mode = ConnMode::HttpWriteClose;
                                break;
                            }
                            OPCODE_TEXT
                                if core::str::from_utf8(&frame.payload)
                                    .is_ok_and(|s| s.trim() == "refresh") =>
                            {
                                let snap_frame = encode_ws_frame(
                                    true,
                                    OPCODE_TEXT,
                                    None,
                                    latest_ws_event_json.as_bytes(),
                                );
                                slot.tx_buf.extend_from_slice(&snap_frame);
                            }
                            _ => {}
                        }
                    }
                    if sock.state() == TcpState::CloseWait || tls_peer_closed {
                        sock.close();
                    }
                }
            }

            if effects.requests_served > prev_reqs {
                let delta = effects.requests_served - prev_reqs;
                self.total_requests_served = self.total_requests_served.saturating_add(delta);
                if slot.tls_enabled {
                    self.tls_requests_served = self.tls_requests_served.saturating_add(delta);
                }
            }

            // 4. Encrypt & drain outbound bytes into smoltcp's TCP send buffer.
            if let Some(tls) = &mut slot.tls {
                if slot.tx_off < slot.tx_buf.len() {
                    tls.queue_plaintext(&slot.tx_buf[slot.tx_off..]);
                    slot.tx_buf.clear();
                    slot.tx_off = 0;
                }
                if slot.mode == ConnMode::HttpWriteClose && slot.tx_buf.is_empty() {
                    tls.queue_close_notify();
                }
                let mut ignored = Vec::new();
                if tls.poll(&mut ignored).is_err() {
                    sock.abort();
                    slot.reset();
                    continue;
                }
                if !ignored.is_empty() {
                    let avail = (MAX_HTTP_REQ_BYTES * 2).saturating_sub(slot.rx_buf.len());
                    let take = ignored.len().min(avail);
                    slot.rx_buf.extend_from_slice(&ignored[..take]);
                }
                while !tls.pending_ciphertext().is_empty() && sock.can_send() {
                    match sock.send_slice(tls.pending_ciphertext()) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            slot.last_activity_ms = now_ms;
                            tls.consume_ciphertext(n);
                        }
                    }
                }
                if slot.mode == ConnMode::HttpWriteClose
                    && slot.tx_buf.is_empty()
                    && tls.tx_flushed()
                    && sock.state() == TcpState::Established
                {
                    sock.close();
                }
            } else {
                while slot.tx_off < slot.tx_buf.len() && sock.can_send() {
                    match sock.send_slice(&slot.tx_buf[slot.tx_off..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            slot.last_activity_ms = now_ms;
                            slot.tx_off += n;
                        }
                    }
                }
                if slot.tx_off >= slot.tx_buf.len() && !slot.tx_buf.is_empty() {
                    slot.tx_buf.clear();
                    slot.tx_off = 0;
                }
                if slot.mode == ConnMode::HttpWriteClose
                    && slot.tx_buf.is_empty()
                    && sock.state() == TcpState::Established
                {
                    sock.close();
                }
            }
        }

        effects
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http_request(
    slot: &mut ConnSlot,
    req_head: &str,
    body: &str,
    now_ms: u64,
    num_partitions: usize,
    latest_snapshot_json: &str,
    latest_ws_event_json: &str,
    health_line: &str,
    metrics_text: &str,
    last_crash_json: &str,
    effects: &mut HttpTickEffects,
) {
    let mut lines = req_head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    effects.requests_served += 1;

    if method == "GET" && path == "/ws/live" {
        let hdrs: Vec<(&str, &str)> = lines
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                Some((k.trim(), v.trim()))
            })
            .collect();
        match validate_client_handshake_headers(hdrs) {
            Ok(accept) => {
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                slot.tx_buf.extend_from_slice(resp.as_bytes());
                let init_frame =
                    encode_ws_frame(true, OPCODE_TEXT, None, latest_ws_event_json.as_bytes());
                slot.tx_buf.extend_from_slice(&init_frame);
                slot.mode = ConnMode::WebSocket;
                return;
            }
            Err(_) => {
                queue_http_response(
                    slot,
                    "400 Bad Request",
                    "text/plain",
                    b"invalid WebSocket upgrade headers\n",
                );
                return;
            }
        }
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            queue_http_response(
                slot,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
            );
        }
        ("GET", "/style.css") => {
            queue_http_response(
                slot,
                "200 OK",
                "text/css; charset=utf-8",
                STYLE_CSS.as_bytes(),
            );
        }
        ("GET", "/app.js") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            );
        }
        ("GET", "/api/status") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/json",
                latest_snapshot_json.as_bytes(),
            );
        }
        ("GET", "/health") => {
            queue_http_response(slot, "200 OK", "text/plain", health_line.as_bytes());
        }
        ("GET", "/metrics") => {
            queue_http_response(
                slot,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                metrics_text.as_bytes(),
            );
        }
        ("GET", "/api/last-crash") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/json",
                last_crash_json.as_bytes(),
            );
        }
        ("POST", "/api/trade") => {
            if let Some(trade) = parse_trade_json(body, now_ms, num_partitions) {
                let ack = format!(
                    "{{\"accepted\":true,\"ticker\":\"{}\",\"partition\":{}}}\n",
                    trade.ticker, trade.partition
                );
                effects.injected_trades.push(trade);
                queue_http_response(slot, "202 Accepted", "application/json", ack.as_bytes());
            } else {
                queue_http_response(
                    slot,
                    "400 Bad Request",
                    "application/json",
                    b"{\"accepted\":false,\"error\":\"expected ticker, price_cents, qty\"}\n",
                );
            }
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/shutdown") => {
            effects.shutdown_requested = true;
            queue_http_response(slot, "200 OK", "text/plain", b"bye\n");
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/debug/wx-fault") => {
            effects.wx_fault_requested = true;
            queue_http_response(
                slot,
                "200 OK",
                "text/plain",
                b"triggering W^X rodata page fault\n",
            );
        }
        _ => {
            queue_http_response(slot, "404 Not Found", "text/plain", b"not found\n");
        }
    }
}

fn queue_http_response(slot: &mut ConnSlot, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    slot.tx_buf.extend_from_slice(head.as_bytes());
    slot.tx_buf.extend_from_slice(body);
    slot.mode = ConnMode::HttpWriteClose;
}

fn parse_content_length(req_head: &str) -> usize {
    for line in req_head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            return n;
        }
    }
    0
}
