//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` multi-connection
//! HTTP/1.1 (with persistent Keep-Alive) + HTTPS (TLS 1.3) + RFC 6455 WebSocket
//! (WS/WSS) server over [`smoltcp`] TCP sockets,
//! [`glommio_metal_drivers::MetalTlsSession`], and [`ws_core`], with Slowloris
//! and idle connection timeout eviction.

#![forbid(unsafe_code)]

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::fmt::Write as _;

use bytes::BytesMut;
use glommio_metal_drivers::{
    ConnTimeoutConfig, MetalTlsSession, configure_low_latency_tcp, rustls::ServerConfig,
};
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
pub const NUM_HTTP_SLOTS: usize = 32;
/// Number of concurrent TLS 1.3 HTTPS/WSS TCP slots listening on [`TLS_LISTEN_PORT`].
pub const NUM_TLS_SLOTS: usize = 8;

/// Plaintext HTTP/WebSocket listening port.
pub const LISTEN_PORT: u16 = 8080;
/// TLS 1.3 HTTPS/WSS listening port.
pub const TLS_LISTEN_PORT: u16 = 8443;

const TCP_RX_BUF_BYTES: usize = 32_768;
const TCP_TX_BUF_BYTES: usize = 65_536;
const MAX_HTTP_REQ_BYTES: usize = 4096;
const MAX_WS_TX_BACKLOG: usize = 32_768;

/// Deterministic 16 KiB static payload for bulk HTTP/TLS streaming benchmarks.
#[cfg(feature = "qemu-exit")]
static BULK_BENCH_PAYLOAD: [u8; 16_384] = [b'G'; 16_384];

// Ensure all HTTP + TLS slots fit inside our 64-bit `active_mask`.
const _: () = assert!(NUM_HTTP_SLOTS + NUM_TLS_SLOTS <= 64);

/// Static immutable unikernel descriptors used to lazily format `/health` and
/// `/metrics` responses on demand.
#[derive(Debug, Clone, Copy)]
pub struct StaticTelemetry {
    pub nic_driver: &'static str,
    pub io_mode: &'static str,
    pub net_queues: usize,
    pub tx_csum_on: bool,
    pub online_cores: usize,
    pub compute_shards: usize,
    pub rss_workers_count: usize,
    pub free_ram_bytes: u64,
    pub msix_on: bool,
    pub tls_on: bool,
    pub udp_port: u16,
    pub crash_recovered_flag: u64,
}

/// Zero-allocation snapshot of live unikernel counters passed by value into
/// [`HttpWsServer::poll`] so `/health` and `/metrics` are only formatted when
/// requested.
#[derive(Debug, Clone, Copy)]
pub struct LiveTelemetry<'a> {
    pub ip: &'a str,
    pub uptime_ms: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub doorbell_rings: u64,
    pub irq_count: u64,
    pub ipi_irqs: u64,
    pub tx_drops: u64,
    pub udp_rx: u64,
    pub udp_tx: u64,
    pub wdt_pets: u64,
    pub reports_published: u64,
    pub wal_frames_persisted: u64,
    pub wal_frames_recovered: u64,
    pub wal_last_write_us: u64,
    pub wal_max_write_us: u64,
    pub trades_total: u64,
}

#[inline]
fn push_u64_ascii_str(out: &mut String, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // SAFETY: `tmp[i..]` contains exclusively ASCII digits `'0'..='9'`.
    // Using `from_utf8` keeps `#![forbid(unsafe_code)]` intact.
    if let Ok(digits) = core::str::from_utf8(&tmp[i..]) {
        out.push_str(digits);
    }
}

fn build_health_static_prefix(st: &StaticTelemetry) -> String {
    format!(
        "ok driver={} io_mode={} net_q={} tx_csum={} cores={} compute_shards={} ip=",
        st.nic_driver, st.io_mode, st.net_queues, st.tx_csum_on, st.online_cores, st.compute_shards,
    )
}

fn build_health_mid_static(st: &StaticTelemetry) -> String {
    format!(
        " port={LISTEN_PORT} tls_port={TLS_LISTEN_PORT} udp_port={} tls={} tls_reqs=",
        st.udp_port, st.tls_on,
    )
}

fn build_health_tail_static(st: &StaticTelemetry) -> String {
    format!(" msix={} msix_irqs=", st.msix_on)
}

/// Fast zero-`core::fmt` formatting of the `/health` plain-text response into
/// `out` using precomputed static segments and direct ASCII integer encoding.
#[allow(clippy::too_many_arguments)]
fn format_health_fast(
    out: &mut String,
    prefix: &str,
    mid: &str,
    tail: &str,
    crash_recovered_flag: u64,
    live: &LiveTelemetry<'_>,
    tls_reqs: u64,
    timeouts: u64,
    ws_clients: usize,
) {
    out.clear();
    out.push_str(prefix);
    out.push_str(live.ip);
    out.push_str(mid);
    push_u64_ascii_str(out, tls_reqs);
    out.push_str(" udp_rx=");
    push_u64_ascii_str(out, live.udp_rx);
    out.push_str(" timeouts=");
    push_u64_ascii_str(out, timeouts);
    out.push_str(" reports=");
    push_u64_ascii_str(out, live.reports_published);
    out.push_str(" wal=");
    push_u64_ascii_str(out, live.wal_frames_persisted);
    out.push_str(" wal_recovered=");
    push_u64_ascii_str(out, live.wal_frames_recovered);
    out.push_str(" crash_recovered=");
    push_u64_ascii_str(out, crash_recovered_flag);
    out.push_str(" wdt_pets=");
    push_u64_ascii_str(out, live.wdt_pets);
    out.push_str(" ws=");
    push_u64_ascii_str(out, ws_clients as u64);
    out.push_str(tail);
    push_u64_ascii_str(out, live.irq_count);
    out.push_str(" ipi_irqs=");
    push_u64_ascii_str(out, live.ipi_irqs);
    out.push('\n');
}

/// Formats the `/health` plain-text response into `out` without allocating a
/// fresh `String` when `out` has sufficient capacity.
pub fn format_health_into(
    out: &mut String,
    st: &StaticTelemetry,
    live: &LiveTelemetry<'_>,
    tls_reqs: u64,
    timeouts: u64,
    ws_clients: usize,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ok driver={} io_mode={} net_q={} tx_csum={} cores={} compute_shards={} ip={} port={LISTEN_PORT} tls_port={TLS_LISTEN_PORT} udp_port={} tls={} tls_reqs={tls_reqs} udp_rx={} timeouts={timeouts} reports={} wal={} wal_recovered={} crash_recovered={} wdt_pets={} ws={ws_clients} msix={} msix_irqs={} ipi_irqs={}",
        st.nic_driver,
        st.io_mode,
        st.net_queues,
        st.tx_csum_on,
        st.online_cores,
        st.compute_shards,
        live.ip,
        st.udp_port,
        st.tls_on,
        live.udp_rx,
        live.reports_published,
        live.wal_frames_persisted,
        live.wal_frames_recovered,
        st.crash_recovered_flag,
        live.wdt_pets,
        st.msix_on,
        live.irq_count,
        live.ipi_irqs,
    );
}

/// Formats the Prometheus `/metrics` exposition payload into `out` on demand.
#[allow(clippy::too_many_arguments)]
fn format_metrics_into(
    out: &mut String,
    st: &StaticTelemetry,
    live: &LiveTelemetry<'_>,
    total_reqs: u64,
    tls_reqs: u64,
    timeouts: u64,
    ws_clients: usize,
) {
    out.clear();
    let _ = write!(
        out,
        "# HELP metal_uptime_seconds Unikernel uptime in seconds.\n\
         # TYPE metal_uptime_seconds gauge\n\
         metal_uptime_seconds {}.{:03}\n\
         # HELP metal_cores_online Online SMP CPU cores.\n\
         # TYPE metal_cores_online gauge\n\
         metal_cores_online {}\n\
         # HELP metal_compute_shards Active compute partition shards.\n\
         # TYPE metal_compute_shards gauge\n\
         metal_compute_shards {}\n\
         # HELP metal_net_queues Active hardware NIC RX/TX queue pairs.\n\
         # TYPE metal_net_queues gauge\n\
         metal_net_queues {}\n\
         # HELP metal_rss_net_workers Active secondary per-core RSS network workers.\n\
         # TYPE metal_rss_net_workers gauge\n\
         metal_rss_net_workers {}\n\
         # HELP metal_net_tx_csum_offload Whether NIC hardware TX L4 checksum offload is enabled.\n\
         # TYPE metal_net_tx_csum_offload gauge\n\
         metal_net_tx_csum_offload {}\n\
         # HELP metal_phys_ram_bytes Free physical RAM discovered at boot.\n\
         # TYPE metal_phys_ram_bytes gauge\n\
         metal_phys_ram_bytes {}\n\
         # HELP metal_net_rx_packets_total Total Ethernet frames received on Queue 0.\n\
         # TYPE metal_net_rx_packets_total counter\n\
         metal_net_rx_packets_total {}\n\
         # HELP metal_net_tx_packets_total Total Ethernet frames transmitted on Queue 0.\n\
         # TYPE metal_net_tx_packets_total counter\n\
         metal_net_tx_packets_total {}\n\
         # HELP metal_net_doorbell_rings_total Total RX + TX MMIO doorbell writes on Queue 0 (SPDK batched).\n\
         # TYPE metal_net_doorbell_rings_total counter\n\
         metal_net_doorbell_rings_total {}\n\
         # HELP metal_udp_rx_datagrams_total Total zero-copy UDP datagrams received on :9000.\n\
         # TYPE metal_udp_rx_datagrams_total counter\n\
         metal_udp_rx_datagrams_total {}\n\
         # HELP metal_udp_tx_datagrams_total Total zero-copy UDP datagrams transmitted on :9000.\n\
         # TYPE metal_udp_tx_datagrams_total counter\n\
         metal_udp_tx_datagrams_total {}\n\
         # HELP metal_net_msix_irqs_total Total NIC PCIe MSI-X interrupts serviced.\n\
         # TYPE metal_net_msix_irqs_total counter\n\
         metal_net_msix_irqs_total {}\n\
         # HELP metal_ipi_irqs_total Total cross-core Dekker wake IPIs serviced.\n\
         # TYPE metal_ipi_irqs_total counter\n\
         metal_ipi_irqs_total {}\n\
         # HELP metal_net_tx_drops_total Total NIC TX frames dropped.\n\
         # TYPE metal_net_tx_drops_total counter\n\
         metal_net_tx_drops_total {}\n\
         # HELP metal_http_requests_total Total HTTP/HTTPS/WS requests served.\n\
         # TYPE metal_http_requests_total counter\n\
         metal_http_requests_total {total_reqs}\n\
         # HELP metal_tls_requests_total Total TLS 1.3 HTTPS/WSS requests served.\n\
         # TYPE metal_tls_requests_total counter\n\
         metal_tls_requests_total {tls_reqs}\n\
         # HELP metal_conn_timeouts_total Total idle/Slowloris connections evicted.\n\
         # TYPE metal_conn_timeouts_total counter\n\
         metal_conn_timeouts_total {timeouts}\n\
         # HELP metal_ws_clients Active upgraded WebSocket clients.\n\
         # TYPE metal_ws_clients gauge\n\
         metal_ws_clients {ws_clients}\n\
         # HELP metal_wal_frames_persisted_total Durable journal-core WAL frames written.\n\
         # TYPE metal_wal_frames_persisted_total counter\n\
         metal_wal_frames_persisted_total {}\n\
         # HELP metal_wal_frames_recovered_total WAL frames recovered on cold boot.\n\
         # TYPE metal_wal_frames_recovered_total gauge\n\
         metal_wal_frames_recovered_total {}\n\
         # HELP metal_wal_write_last_us Duration of most recent NVMe WAL write+flush in microseconds.\n\
         # TYPE metal_wal_write_last_us gauge\n\
         metal_wal_write_last_us {}\n\
         # HELP metal_wal_write_max_us Peak NVMe WAL write+flush duration in microseconds.\n\
         # TYPE metal_wal_write_max_us gauge\n\
         metal_wal_write_max_us {}\n\
         # HELP metal_watchdog_pets_total Total Intel i6300esb hardware watchdog heartbeats.\n\
         # TYPE metal_watchdog_pets_total counter\n\
         metal_watchdog_pets_total {}\n\
         # HELP metal_crash_recovered Whether a prior CRC32C crash dump was recovered on boot.\n\
         # TYPE metal_crash_recovered gauge\n\
         metal_crash_recovered {}\n\
         # HELP metal_trades_total Total synthetic + externally injected trades processed.\n\
         # TYPE metal_trades_total counter\n\
         metal_trades_total {}\n\
         # HELP metal_reports_published_total Total Top-10 slide reports emitted.\n\
         # TYPE metal_reports_published_total counter\n\
         metal_reports_published_total {}\n",
        live.uptime_ms / 1000,
        live.uptime_ms % 1000,
        st.online_cores,
        st.compute_shards,
        st.net_queues,
        st.rss_workers_count,
        u64::from(st.tx_csum_on),
        st.free_ram_bytes,
        live.rx_packets,
        live.tx_packets,
        live.doorbell_rings,
        live.udp_rx,
        live.udp_tx,
        live.irq_count,
        live.ipi_irqs,
        live.tx_drops,
        live.wal_frames_persisted,
        live.wal_frames_recovered,
        live.wal_last_write_us,
        live.wal_max_write_us,
        live.wdt_pets,
        st.crash_recovered_flag,
        live.trades_total,
        live.reports_published,
    );
}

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
    /// True if at least one connection still has unsent outbound data or
    /// pipelined inbound data requiring another immediate poll pass.
    pub has_pending_work: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnMode {
    /// Reading an HTTP/1.1 request (initial or persistent keep-alive).
    HttpRead,
    /// Streaming an HTTP/1.1 response on a persistent keep-alive connection,
    /// then returning to [`ConnMode::HttpRead`] once drained.
    HttpWriteKeepAlive,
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
    pending_recycle: bool,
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
        self.pending_recycle = false;
        self.last_activity_ms = 0;
        self.rx_buf.clear();
        self.tx_buf.clear();
        self.tx_off = 0;
    }
}

/// Multi-connection HTTP/1.1 + TLS 1.3 HTTPS + WebSocket (WS/WSS) server backed
/// by fixed pools of `smoltcp` TCP sockets, 64-bit active-slot bitmask tracking,
/// and idle timeout eviction.
pub struct HttpWsServer {
    slots: Vec<ConnSlot>,
    /// Bit `i` is set whenever `slots[i]` is not currently in `TcpState::Listen`.
    active_mask: u64,
    ws_clients: usize,
    tls_config: Option<Arc<ServerConfig>>,
    timeouts: ConnTimeoutConfig,
    static_telemetry: StaticTelemetry,
    health_prefix: String,
    health_mid: String,
    health_tail: String,
    timed_out_connections: u64,
    total_requests_served: u64,
    tls_requests_served: u64,
    tls_scratch: Vec<u8>,
    body_scratch: String,
}

impl HttpWsServer {
    /// Allocates plaintext TCP slots on [`LISTEN_PORT`] and (when `tls_config`
    /// is `Some`) TLS 1.3 TCP slots on [`TLS_LISTEN_PORT`].
    pub fn new(
        sockets: &mut SocketSet<'_>,
        tls_config: Option<Arc<ServerConfig>>,
        timeouts: ConnTimeoutConfig,
        static_telemetry: StaticTelemetry,
    ) -> Self {
        Self::with_slot_counts(
            sockets,
            tls_config,
            timeouts,
            static_telemetry,
            NUM_HTTP_SLOTS,
            NUM_TLS_SLOTS,
        )
    }

    /// Allocates custom `http_slots` plaintext TCP slots on [`LISTEN_PORT`] and
    /// `tls_slots` TLS 1.3 slots on [`TLS_LISTEN_PORT`] (total must be `<= 64`).
    pub fn with_slot_counts(
        sockets: &mut SocketSet<'_>,
        tls_config: Option<Arc<ServerConfig>>,
        timeouts: ConnTimeoutConfig,
        static_telemetry: StaticTelemetry,
        http_slots: usize,
        tls_slots: usize,
    ) -> Self {
        let active_tls_slots = if tls_config.is_some() { tls_slots } else { 0 };
        assert!(http_slots + active_tls_slots <= 64);
        let mut slots = Vec::with_capacity(http_slots + active_tls_slots);
        for _ in 0..http_slots {
            slots.push(Self::alloc_slot(sockets, LISTEN_PORT, false));
        }
        for _ in 0..active_tls_slots {
            slots.push(Self::alloc_slot(sockets, TLS_LISTEN_PORT, true));
        }
        let health_prefix = build_health_static_prefix(&static_telemetry);
        let health_mid = build_health_mid_static(&static_telemetry);
        let health_tail = build_health_tail_static(&static_telemetry);
        Self {
            slots,
            active_mask: 0,
            ws_clients: 0,
            tls_config,
            timeouts,
            static_telemetry,
            health_prefix,
            health_mid,
            health_tail,
            timed_out_connections: 0,
            total_requests_served: 0,
            tls_requests_served: 0,
            tls_scratch: Vec::with_capacity(4096),
            body_scratch: String::with_capacity(4096),
        }
    }

    fn alloc_slot(sockets: &mut SocketSet<'_>, port: u16, tls_enabled: bool) -> ConnSlot {
        let rx = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_BYTES]);
        let tx = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_BYTES]);
        let mut sock = tcp::Socket::new(rx, tx);
        configure_low_latency_tcp(&mut sock);
        sock.listen(port).expect("tcp listen");
        let handle = sockets.add(sock);
        ConnSlot {
            handle,
            port,
            tls_enabled,
            tls: None,
            mode: ConnMode::HttpRead,
            was_active: false,
            pending_recycle: false,
            last_activity_ms: 0,
            rx_buf: BytesMut::with_capacity(1024),
            tx_buf: Vec::with_capacity(1024),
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
    #[inline]
    pub const fn ws_client_count(&self) -> usize {
        self.ws_clients
    }

    /// Total connections evicted due to Slowloris, handshake, write-stall, or
    /// WebSocket idle timeouts.
    #[inline]
    pub const fn timed_out_connections(&self) -> u64 {
        self.timed_out_connections
    }

    /// Total HTTP/WS requests served over TLS 1.3 (`:8443`).
    #[inline]
    pub const fn tls_requests_served(&self) -> u64 {
        self.tls_requests_served
    }

    /// Broadcasts one RFC 6455 text frame (`ws_json`) to every upgraded `/ws/live`
    /// client (both WS and TLS 1.3 WSS).
    pub fn broadcast_ws_text(&mut self, ws_json: &str) {
        if self.ws_clients == 0 {
            return;
        }
        let frame = encode_ws_frame(true, OPCODE_TEXT, None, ws_json.as_bytes());
        let mut bits = self.active_mask;
        while bits != 0 {
            let idx = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let slot = &mut self.slots[idx];
            if slot.mode != ConnMode::WebSocket {
                continue;
            }
            if slot.tx_buf.len().saturating_sub(slot.tx_off) + frame.len() <= MAX_WS_TX_BACKLOG {
                slot.tx_buf.extend_from_slice(&frame);
            }
        }
    }

    /// Advances active HTTP, HTTPS (TLS 1.3), and WebSocket connections, enforcing
    /// idle and Slowloris timeouts.
    ///
    /// When `scan_listeners` is `false` (for example on ticks with zero non-UDP
    /// RX packets), idle `TcpState::Listen` sockets are skipped in O(active) via
    /// `active_mask`.
    #[allow(clippy::too_many_arguments)]
    pub fn poll(
        &mut self,
        sockets: &mut SocketSet<'_>,
        now_ms: u64,
        scan_listeners: bool,
        num_partitions: usize,
        latest_snapshot_json: &str,
        latest_ws_event_json: &str,
        live_telemetry: &LiveTelemetry<'_>,
        last_crash_json: &str,
        #[cfg(feature = "qemu-exit")] wal_bench: &mut impl FnMut(usize, usize, bool) -> String,
    ) -> HttpTickEffects {
        let mut effects = HttpTickEffects::default();

        // Fast-exit on pure UDP or idle ticks when zero TCP sockets are active.
        if !scan_listeners && self.active_mask == 0 {
            return effects;
        }

        // When new TCP RX frames may have arrived, promote any `Listen` sockets
        // that accepted a SYN into `active_mask`.
        if scan_listeners {
            let mut idle_mask = ((1u64 << self.slots.len()) - 1) & !self.active_mask;
            while idle_mask != 0 {
                let idx = idle_mask.trailing_zeros() as usize;
                idle_mask &= idle_mask - 1;
                let sock = sockets.get_mut::<tcp::Socket<'_>>(self.slots[idx].handle);
                if sock.state() != TcpState::Listen {
                    self.active_mask |= 1u64 << idx;
                }
            }
        }

        let static_telemetry = self.static_telemetry;
        let mut bits = self.active_mask;
        while bits != 0 {
            let idx = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let bit = 1u64 << idx;
            let slot = &mut self.slots[idx];
            let sock = sockets.get_mut::<tcp::Socket<'_>>(slot.handle);

            // Re-arm closed or aborted sockets for fresh incoming connections.
            // When a connection enters `TimeWait` during `poll_ingress()`, defer
            // recycling by one tick so `flush_egress()` transmits the final TCP
            // ACK for the peer's FIN before `sock.listen()` resets socket state.
            if !sock.is_open() {
                if sock.state() == TcpState::TimeWait && !slot.pending_recycle {
                    slot.pending_recycle = true;
                    effects.has_pending_work = true;
                    continue;
                }
                if slot.mode == ConnMode::WebSocket {
                    self.ws_clients = self.ws_clients.saturating_sub(1);
                }
                slot.reset();
                configure_low_latency_tcp(sock);
                let _ = sock.listen(slot.port);
                self.active_mask &= !bit;
                continue;
            }

            // Still waiting in LISTEN state; no active client yet.
            if sock.state() == TcpState::Listen {
                slot.was_active = false;
                self.active_mask &= !bit;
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
                let mut tmp = [0u8; 4096];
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
                self.tls_scratch.clear();
                match tls.poll(&mut self.tls_scratch) {
                    Ok(st) => {
                        if !self.tls_scratch.is_empty() {
                            slot.last_activity_ms = now_ms;
                            let avail = (MAX_HTTP_REQ_BYTES * 2).saturating_sub(slot.rx_buf.len());
                            let take = self.tls_scratch.len().min(avail);
                            slot.rx_buf.extend_from_slice(&self.tls_scratch[..take]);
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
                if slot.mode == ConnMode::WebSocket {
                    self.ws_clients = self.ws_clients.saturating_sub(1);
                }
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
                    ConnMode::HttpWriteKeepAlive | ConnMode::HttpWriteClose => {
                        idle_ms >= self.timeouts.write_stall_ms
                    }
                    ConnMode::WebSocket => idle_ms >= self.timeouts.ws_idle_ms,
                }
            };
            if timed_out {
                if slot.mode == ConnMode::WebSocket {
                    self.ws_clients = self.ws_clients.saturating_sub(1);
                }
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
                        if content_len > MAX_HTTP_REQ_BYTES {
                            queue_http_response(
                                slot,
                                "413 Payload Too Large",
                                "text/plain",
                                b"request body too large\n",
                                false,
                            );
                            slot.rx_buf.clear();
                        } else {
                            let body_start = hdr_end + 4;
                            let total_needed = body_start + content_len;
                            if slot.rx_buf.len() >= total_needed {
                                let raw = slot.rx_buf.split_to(total_needed).freeze();
                                let req_head = core::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
                                let body = if content_len > 0 {
                                    core::str::from_utf8(&raw[body_start..total_needed])
                                        .unwrap_or("")
                                } else {
                                    ""
                                };
                                let was_ws = slot.mode == ConnMode::WebSocket;
                                handle_http_request(
                                    slot,
                                    req_head,
                                    body,
                                    now_ms,
                                    num_partitions,
                                    latest_snapshot_json,
                                    latest_ws_event_json,
                                    &static_telemetry,
                                    &self.health_prefix,
                                    &self.health_mid,
                                    &self.health_tail,
                                    live_telemetry,
                                    self.total_requests_served,
                                    self.tls_requests_served,
                                    self.timed_out_connections,
                                    self.ws_clients,
                                    &mut self.body_scratch,
                                    last_crash_json,
                                    #[cfg(feature = "qemu-exit")]
                                    wal_bench,
                                    &mut effects,
                                );
                                if !was_ws && slot.mode == ConnMode::WebSocket {
                                    self.ws_clients = self.ws_clients.saturating_add(1);
                                }
                            }
                        }
                    } else if slot.rx_buf.len() >= MAX_HTTP_REQ_BYTES {
                        queue_http_response(
                            slot,
                            "400 Bad Request",
                            "text/plain",
                            b"request header too large\n",
                            false,
                        );
                        slot.rx_buf.clear();
                    } else if sock.state() == TcpState::CloseWait || tls_peer_closed {
                        sock.close();
                    }
                }
                ConnMode::HttpWriteKeepAlive | ConnMode::HttpWriteClose => {}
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
                                self.ws_clients = self.ws_clients.saturating_sub(1);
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
                    if slot.tx_off == 0 {
                        tls.queue_plaintext_buf(&mut slot.tx_buf);
                    } else {
                        tls.queue_plaintext(&slot.tx_buf[slot.tx_off..]);
                        slot.tx_buf.clear();
                        slot.tx_off = 0;
                    }
                }
                if slot.mode == ConnMode::HttpWriteClose && slot.tx_buf.is_empty() {
                    tls.queue_close_notify();
                }
                self.tls_scratch.clear();
                if tls.poll(&mut self.tls_scratch).is_err() {
                    if slot.mode == ConnMode::WebSocket {
                        self.ws_clients = self.ws_clients.saturating_sub(1);
                    }
                    sock.abort();
                    slot.reset();
                    continue;
                }
                if !self.tls_scratch.is_empty() {
                    let avail = (MAX_HTTP_REQ_BYTES * 2).saturating_sub(slot.rx_buf.len());
                    let take = self.tls_scratch.len().min(avail);
                    slot.rx_buf.extend_from_slice(&self.tls_scratch[..take]);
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
                if slot.tx_buf.is_empty() && tls.tx_flushed() {
                    match slot.mode {
                        ConnMode::HttpWriteKeepAlive => {
                            slot.mode = ConnMode::HttpRead;
                            if tls_peer_closed || sock.state() == TcpState::CloseWait {
                                sock.close();
                            }
                        }
                        ConnMode::HttpWriteClose
                            if matches!(
                                sock.state(),
                                TcpState::Established | TcpState::CloseWait
                            ) =>
                        {
                            sock.close();
                        }
                        _ => {}
                    }
                } else {
                    effects.has_pending_work = true;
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
                if slot.tx_buf.is_empty() {
                    match slot.mode {
                        ConnMode::HttpWriteKeepAlive => {
                            slot.mode = ConnMode::HttpRead;
                            if sock.state() == TcpState::CloseWait {
                                sock.close();
                            }
                        }
                        ConnMode::HttpWriteClose
                            if matches!(
                                sock.state(),
                                TcpState::Established | TcpState::CloseWait
                            ) =>
                        {
                            sock.close();
                        }
                        _ => {}
                    }
                } else {
                    effects.has_pending_work = true;
                }
            }

            if !slot.rx_buf.is_empty() && slot.mode == ConnMode::HttpRead {
                effects.has_pending_work = true;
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
    static_telemetry: &StaticTelemetry,
    health_prefix: &str,
    health_mid: &str,
    health_tail: &str,
    live_telemetry: &LiveTelemetry<'_>,
    total_reqs_before: u64,
    tls_reqs_before: u64,
    timeouts: u64,
    ws_clients: usize,
    body_scratch: &mut String,
    last_crash_json: &str,
    #[cfg(feature = "qemu-exit")] wal_bench: &mut impl FnMut(usize, usize, bool) -> String,
    effects: &mut HttpTickEffects,
) {
    let mut lines = req_head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");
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
                    false,
                );
                return;
            }
        }
    }

    let keep_alive = should_keep_alive(req_head, version);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            queue_http_response(
                slot,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/style.css") => {
            queue_http_response(
                slot,
                "200 OK",
                "text/css; charset=utf-8",
                STYLE_CSS.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/app.js") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/api/status") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/json",
                latest_snapshot_json.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/health") => {
            let tls_reqs_now = tls_reqs_before.saturating_add(u64::from(slot.tls_enabled));
            format_health_fast(
                body_scratch,
                health_prefix,
                health_mid,
                health_tail,
                static_telemetry.crash_recovered_flag,
                live_telemetry,
                tls_reqs_now,
                timeouts,
                ws_clients,
            );
            queue_http_response(
                slot,
                "200 OK",
                "text/plain",
                body_scratch.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/metrics") => {
            let total_reqs_now = total_reqs_before.saturating_add(1);
            let tls_reqs_now = tls_reqs_before.saturating_add(u64::from(slot.tls_enabled));
            format_metrics_into(
                body_scratch,
                static_telemetry,
                live_telemetry,
                total_reqs_now,
                tls_reqs_now,
                timeouts,
                ws_clients,
            );
            queue_http_response(
                slot,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body_scratch.as_bytes(),
                keep_alive,
            );
        }
        ("GET", "/api/last-crash") => {
            queue_http_response(
                slot,
                "200 OK",
                "application/json",
                last_crash_json.as_bytes(),
                keep_alive,
            );
        }
        ("POST", "/api/trade") => {
            if let Some(trade) = parse_trade_json(body, now_ms, num_partitions) {
                body_scratch.clear();
                let _ = writeln!(
                    body_scratch,
                    "{{\"accepted\":true,\"ticker\":\"{}\",\"partition\":{}}}",
                    trade.ticker, trade.partition
                );
                effects.injected_trades.push(trade);
                queue_http_response(
                    slot,
                    "202 Accepted",
                    "application/json",
                    body_scratch.as_bytes(),
                    keep_alive,
                );
            } else {
                queue_http_response(
                    slot,
                    "400 Bad Request",
                    "application/json",
                    b"{\"accepted\":false,\"error\":\"expected ticker, price_cents, qty\"}\n",
                    keep_alive,
                );
            }
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/shutdown") => {
            effects.shutdown_requested = true;
            queue_http_response(slot, "200 OK", "text/plain", b"bye\n", false);
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/debug/wx-fault") => {
            effects.wx_fault_requested = true;
            queue_http_response(
                slot,
                "200 OK",
                "text/plain",
                b"triggering W^X rodata page fault\n",
                false,
            );
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/bench/bulk") => {
            let bytes = parse_query_usize(raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                .clamp(1, BULK_BENCH_PAYLOAD.len());
            queue_http_response(
                slot,
                "200 OK",
                "application/octet-stream",
                &BULK_BENCH_PAYLOAD[..bytes],
                keep_alive,
            );
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/bench/wal") => {
            let pages = parse_query_usize(raw_path, "pages", 128);
            let qd = parse_query_usize(raw_path, "qd", 1);
            let use_fua = raw_path.contains("mode=fua");
            let json = wal_bench(pages, qd, use_fua);
            queue_http_response(
                slot,
                "200 OK",
                "application/json",
                json.as_bytes(),
                keep_alive,
            );
        }
        _ => {
            queue_http_response(
                slot,
                "404 Not Found",
                "text/plain",
                b"not found\n",
                keep_alive,
            );
        }
    }
}

fn push_usize_ascii(buf: &mut Vec<u8>, mut n: usize) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[i..]);
}

fn queue_http_response(
    slot: &mut ConnSlot,
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) {
    slot.tx_buf.reserve(128 + body.len());
    slot.tx_buf.extend_from_slice(b"HTTP/1.1 ");
    slot.tx_buf.extend_from_slice(status.as_bytes());
    slot.tx_buf.extend_from_slice(b"\r\nContent-Type: ");
    slot.tx_buf.extend_from_slice(content_type.as_bytes());
    slot.tx_buf.extend_from_slice(b"\r\nContent-Length: ");
    push_usize_ascii(&mut slot.tx_buf, body.len());
    if keep_alive {
        slot.tx_buf
            .extend_from_slice(b"\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n");
        slot.mode = ConnMode::HttpWriteKeepAlive;
    } else {
        slot.tx_buf
            .extend_from_slice(b"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        slot.mode = ConnMode::HttpWriteClose;
    }
    slot.tx_buf.extend_from_slice(body);
}

fn should_keep_alive(req_head: &str, version: &str) -> bool {
    for line in req_head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("connection")
        {
            for token in v.split(',') {
                let tok = token.trim();
                if tok.eq_ignore_ascii_case("close") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("keep-alive") {
                    return true;
                }
            }
        }
    }
    !version.eq_ignore_ascii_case("HTTP/1.0")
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

#[cfg(feature = "qemu-exit")]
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
