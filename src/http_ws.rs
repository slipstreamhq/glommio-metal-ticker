//! Pure `#![no_std]` + `alloc` multi-connection HTTP/1.1 + RFC 6455 WebSocket
//! server over [`smoltcp`] TCP sockets and [`ws_core`].

#![forbid(unsafe_code)]

use alloc::{format, vec, vec::Vec};

use bytes::BytesMut;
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

/// Number of concurrent TCP slots listening on port 8080.
pub const NUM_TCP_SLOTS: usize = 8;

/// HTTP/WebSocket listening port.
pub const LISTEN_PORT: u16 = 8080;

const TCP_RX_BUF_BYTES: usize = 4096;
const TCP_TX_BUF_BYTES: usize = 16_384;
const MAX_HTTP_REQ_BYTES: usize = 4096;
const MAX_WS_TX_BACKLOG: usize = 32_768;

/// Side-effect returned from handling an HTTP/WS tick.
#[derive(Debug, Default)]
pub struct HttpTickEffects {
    /// Trades externally submitted via `POST /api/trade`.
    pub injected_trades: Vec<TradeEvent>,
    /// True if `GET /shutdown` was requested (only active with feature `qemu-exit`).
    pub shutdown_requested: bool,
    /// Total HTTP requests served during this tick.
    pub requests_served: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnMode {
    /// Reading an HTTP/1.1 request.
    HttpRead,
    /// Streaming an HTTP/1.1 response then closing the TCP connection.
    HttpWriteClose,
    /// Upgraded RFC 6455 WebSocket (`/ws/live`).
    WebSocket,
}

#[derive(Debug)]
struct ConnSlot {
    handle: SocketHandle,
    mode: ConnMode,
    rx_buf: BytesMut,
    tx_buf: Vec<u8>,
    tx_off: usize,
}

/// Multi-connection HTTP/1.1 + WebSocket server backed by a fixed pool of
/// `smoltcp` TCP sockets.
#[derive(Debug)]
pub struct HttpWsServer {
    slots: Vec<ConnSlot>,
}

impl HttpWsServer {
    /// Allocates [`NUM_TCP_SLOTS`] TCP sockets in `sockets` listening on [`LISTEN_PORT`].
    pub fn new(sockets: &mut SocketSet<'_>) -> Self {
        let mut slots = Vec::with_capacity(NUM_TCP_SLOTS);
        for _ in 0..NUM_TCP_SLOTS {
            let rx = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_BYTES]);
            let tx = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_BYTES]);
            let mut sock = tcp::Socket::new(rx, tx);
            sock.listen(LISTEN_PORT).expect("tcp listen");
            let handle = sockets.add(sock);
            slots.push(ConnSlot {
                handle,
                mode: ConnMode::HttpRead,
                rx_buf: BytesMut::with_capacity(1024),
                tx_buf: Vec::new(),
                tx_off: 0,
            });
        }
        Self { slots }
    }

    /// Returns the number of currently upgraded `/ws/live` WebSocket clients.
    pub fn ws_client_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.mode == ConnMode::WebSocket)
            .count()
    }

    /// Broadcasts one RFC 6455 text frame (`ws_json`) to every upgraded `/ws/live` client.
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

    /// Advances all HTTP and WebSocket connections by reading incoming bytes,
    /// dispatching requests, and draining outbound buffers.
    #[allow(clippy::too_many_arguments)]
    pub fn poll(
        &mut self,
        sockets: &mut SocketSet<'_>,
        now_ms: u64,
        num_partitions: usize,
        latest_snapshot_json: &str,
        latest_ws_event_json: &str,
        health_line: &str,
    ) -> HttpTickEffects {
        let mut effects = HttpTickEffects::default();

        for slot in &mut self.slots {
            let sock = sockets.get_mut::<tcp::Socket<'_>>(slot.handle);

            // Re-arm closed or aborted sockets for fresh incoming connections.
            if !sock.is_open() {
                slot.mode = ConnMode::HttpRead;
                slot.rx_buf.clear();
                slot.tx_buf.clear();
                slot.tx_off = 0;
                let _ = sock.listen(LISTEN_PORT);
                continue;
            }

            // Read any available inbound bytes.
            if sock.can_recv() {
                let mut tmp = [0u8; 1024];
                while sock.can_recv() {
                    match sock.recv_slice(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if slot.rx_buf.len() + n <= MAX_HTTP_REQ_BYTES * 2 {
                                slot.rx_buf.extend_from_slice(&tmp[..n]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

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
                    } else if sock.state() == TcpState::CloseWait {
                        sock.close();
                    }
                }
                ConnMode::HttpWriteClose => {}
                ConnMode::WebSocket => {
                    while let Ok(Some(frame)) = decode_ws_frame(&mut slot.rx_buf, true, 4096) {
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
                    if sock.state() == TcpState::CloseWait {
                        sock.close();
                    }
                }
            }

            // Drain outbound bytes into smoltcp's TCP send buffer.
            while slot.tx_off < slot.tx_buf.len() && sock.can_send() {
                match sock.send_slice(&slot.tx_buf[slot.tx_off..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => slot.tx_off += n,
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
                // Immediately push the latest snapshot over the newly upgraded WebSocket.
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
