//! Stock-ticker HTTP/1.1, HTTPS (TLS 1.3), WebSocket (WS/WSS), and HTTP/3
//! route handlers, embedded dashboard assets, and zero-allocation `/health`
//! and `/metrics` telemetry formatters over [`glommio_metal_node::direct`].

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

#[cfg(feature = "qemu-exit")]
use glommio_metal_node::direct::parse_query_usize;
use glommio_metal_node::direct::{
    H3Request, H3Responder, HttpRequest, HttpResponder, WsReply, push_u64_ascii_str,
};

use crate::ticker::{TradeEvent, parse_trade_json};

/// Embedded dashboard HTML (`GET /`).
pub const INDEX_HTML: &str = include_str!("../static/index.html");
/// Embedded dashboard stylesheet (`GET /style.css`).
pub const STYLE_CSS: &str = include_str!("../static/style.css");
/// Embedded dashboard frontend script (`GET /app.js`).
pub const APP_JS: &str = include_str!("../static/app.js");

/// Plaintext HTTP/WebSocket listening port.
pub const LISTEN_PORT: u16 = 8080;
/// TLS 1.3 HTTPS/WSS and QUIC/HTTP/3 listening port.
pub const TLS_LISTEN_PORT: u16 = 8443;

/// Deterministic 16 KiB static payload for bulk HTTP/TLS/HTTP3 streaming benchmarks.
#[cfg(feature = "qemu-exit")]
static BULK_BENCH_PAYLOAD: [u8; 16_384] = [b'G'; 16_384];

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

/// Zero-allocation snapshot of live unikernel counters passed into route
/// handlers so `/health` and `/metrics` are only formatted when requested.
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

/// Precomputed static string segments enabling zero-`core::fmt`,
/// zero-allocation `/health` formatting across HTTP/1.1, TLS 1.3, HTTP/3, and
/// UDP `:9000`.
pub struct HealthFormatter {
    prefix: String,
    mid: String,
    tail: String,
    crash_recovered_flag: u64,
}

impl HealthFormatter {
    /// Precomputes the static portions of `/health` once at core startup.
    pub fn new(st: &StaticTelemetry) -> Self {
        Self {
            prefix: format!(
                "ok driver={} io_mode={} net_q={} tx_csum={} cores={} compute_shards={} ip=",
                st.nic_driver,
                st.io_mode,
                st.net_queues,
                st.tx_csum_on,
                st.online_cores,
                st.compute_shards,
            ),
            mid: format!(
                " port={LISTEN_PORT} tls_port={TLS_LISTEN_PORT} udp_port={} tls={} tls_reqs=",
                st.udp_port, st.tls_on,
            ),
            tail: format!(" msix={} msix_irqs=", st.msix_on),
            crash_recovered_flag: st.crash_recovered_flag,
        }
    }

    /// Formats `/health` into `out` using direct ASCII integer encoding without
    /// allocating when `out` has sufficient capacity.
    #[allow(clippy::too_many_arguments)]
    pub fn format_into(
        &self,
        out: &mut String,
        live: &LiveTelemetry<'_>,
        tls_reqs: u64,
        h3_reqs: u64,
        timeouts: u64,
        ws_clients: usize,
    ) {
        out.clear();
        out.push_str(&self.prefix);
        out.push_str(live.ip);
        out.push_str(&self.mid);
        push_u64_ascii_str(out, tls_reqs);
        out.push_str(" h3_reqs=");
        push_u64_ascii_str(out, h3_reqs);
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
        push_u64_ascii_str(out, self.crash_recovered_flag);
        out.push_str(" wdt_pets=");
        push_u64_ascii_str(out, live.wdt_pets);
        out.push_str(" ws=");
        push_u64_ascii_str(out, ws_clients as u64);
        out.push_str(&self.tail);
        push_u64_ascii_str(out, live.irq_count);
        out.push_str(" ipi_irqs=");
        push_u64_ascii_str(out, live.ipi_irqs);
        out.push('\n');
    }
}

/// Formats the Prometheus `/metrics` exposition payload into `out` on demand.
#[allow(clippy::too_many_arguments)]
pub fn format_metrics_into(
    out: &mut String,
    st: &StaticTelemetry,
    live: &LiveTelemetry<'_>,
    total_reqs: u64,
    tls_reqs: u64,
    h3_reqs: u64,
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
         # HELP metal_h3_requests_total Total HTTP/3 (QUIC v1) requests served.\n\
         # TYPE metal_h3_requests_total counter\n\
         metal_h3_requests_total {h3_reqs}\n\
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

/// Application side effects produced by handling HTTP/1.1/HTTPS/WS requests.
#[derive(Debug, Default)]
pub struct RouteEffects {
    /// Trades externally submitted via `POST /api/trade`.
    pub injected_trades: Vec<TradeEvent>,
    /// `true` if `GET /shutdown` was requested (only active with feature `qemu-exit`).
    pub shutdown_requested: bool,
    /// `true` if `GET /debug/wx-fault` was requested (only active with feature `qemu-exit`).
    #[cfg(feature = "qemu-exit")]
    pub wx_fault_requested: bool,
}

/// Shared read-only view passed to both HTTP/1.1 and HTTP/3 route handlers.
pub struct RouteContext<'a> {
    pub static_telemetry: &'a StaticTelemetry,
    pub health_fmt: &'a HealthFormatter,
    pub live: &'a LiveTelemetry<'a>,
    pub wall_ms: u64,
    pub compute_shards: usize,
    pub latest_snap_json: &'a str,
    pub latest_ws_json: &'a str,
    pub last_crash_json: &'a str,
    pub h3_reqs: u64,
    pub total_http_reqs: u64,
    pub tls_reqs: u64,
    pub timeouts: u64,
    pub ws_clients: usize,
}

/// Dispatches an incoming HTTP/1.1 or TLS 1.3 HTTPS/WSS request against the
/// stock-ticker routes without per-request heap allocations on the hot path.
pub fn handle_http_request(
    req: HttpRequest<'_>,
    responder: &mut HttpResponder<'_>,
    ctx: &RouteContext<'_>,
    #[cfg(feature = "qemu-exit")] wal_bench: &mut impl FnMut(usize, usize, bool) -> String,
    effects: &mut RouteEffects,
) {
    if req.method == "GET" && req.path == "/ws/live" {
        responder.upgrade_websocket(req.headers_raw, Some(ctx.latest_ws_json.as_bytes()));
        return;
    }

    match (req.method, req.path) {
        ("GET", "/") | ("GET", "/index.html") => {
            responder.respond(
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                req.keep_alive,
            );
        }
        ("GET", "/style.css") => {
            responder.respond(
                "200 OK",
                "text/css; charset=utf-8",
                STYLE_CSS.as_bytes(),
                req.keep_alive,
            );
        }
        ("GET", "/app.js") => {
            responder.respond(
                "200 OK",
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
                req.keep_alive,
            );
        }
        ("GET", "/api/status") => {
            responder.respond(
                "200 OK",
                "application/json",
                ctx.latest_snap_json.as_bytes(),
                req.keep_alive,
            );
        }
        ("GET", "/health") => {
            ctx.health_fmt.format_into(
                responder.scratch,
                ctx.live,
                req.tls_requests_now,
                ctx.h3_reqs,
                req.timed_out_connections,
                req.ws_clients,
            );
            responder.respond_scratch("200 OK", "text/plain", req.keep_alive);
        }
        ("GET", "/metrics") => {
            format_metrics_into(
                responder.scratch,
                ctx.static_telemetry,
                ctx.live,
                req.total_requests_now,
                req.tls_requests_now,
                ctx.h3_reqs,
                req.timed_out_connections,
                req.ws_clients,
            );
            responder.respond_scratch(
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                req.keep_alive,
            );
        }
        ("GET", "/api/last-crash") => {
            responder.respond(
                "200 OK",
                "application/json",
                ctx.last_crash_json.as_bytes(),
                req.keep_alive,
            );
        }
        ("POST", "/api/trade") => {
            if let Some(trade) =
                parse_trade_json(req.body_str().unwrap_or(""), ctx.wall_ms, ctx.compute_shards)
            {
                responder.scratch.clear();
                let _ = writeln!(
                    responder.scratch,
                    "{{\"accepted\":true,\"ticker\":\"{}\",\"partition\":{}}}",
                    trade.ticker, trade.partition
                );
                effects.injected_trades.push(trade);
                responder.respond_scratch("202 Accepted", "application/json", req.keep_alive);
            } else {
                responder.respond(
                    "400 Bad Request",
                    "application/json",
                    b"{\"accepted\":false,\"error\":\"expected ticker, price_cents, qty\"}\n",
                    req.keep_alive,
                );
            }
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/shutdown") => {
            effects.shutdown_requested = true;
            responder.respond("200 OK", "text/plain", b"bye\n", false);
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/debug/wx-fault") => {
            effects.wx_fault_requested = true;
            responder.respond(
                "200 OK",
                "text/plain",
                b"triggering W^X rodata page fault\n",
                false,
            );
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/bench/bulk") => {
            let bytes = parse_query_usize(req.raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                .clamp(1, BULK_BENCH_PAYLOAD.len());
            responder.respond(
                "200 OK",
                "application/octet-stream",
                &BULK_BENCH_PAYLOAD[..bytes],
                req.keep_alive,
            );
        }
        #[cfg(feature = "qemu-exit")]
        ("GET", "/bench/wal") => {
            let pages = parse_query_usize(req.raw_path, "pages", 128);
            let qd = parse_query_usize(req.raw_path, "qd", 1);
            let use_fua = req.raw_path.contains("mode=fua");
            let json = wal_bench(pages, qd, use_fua);
            responder.respond(
                "200 OK",
                "application/json",
                json.as_bytes(),
                req.keep_alive,
            );
        }
        _ => {
            responder.respond(
                "404 Not Found",
                "text/plain",
                b"not found\n",
                req.keep_alive,
            );
        }
    }
}

/// Dispatches an incoming HTTP/3 (QUIC v1 UDP `:8443`) request against the
/// unified stock-ticker routes.
pub fn handle_h3_request(
    req: H3Request<'_>,
    responder: &mut H3Responder<'_>,
    ctx: &RouteContext<'_>,
    h3_reqs_now: u64,
) {
    match req.path {
        "/" | "/index.html" => {
            responder.respond(200, "text/html; charset=utf-8", INDEX_HTML.as_bytes());
        }
        "/style.css" => {
            responder.respond(200, "text/css; charset=utf-8", STYLE_CSS.as_bytes());
        }
        "/app.js" => {
            responder.respond(
                200,
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            );
        }
        "/health" => {
            ctx.health_fmt.format_into(
                responder.scratch,
                ctx.live,
                ctx.tls_reqs,
                h3_reqs_now,
                ctx.timeouts,
                ctx.ws_clients,
            );
            responder.respond_scratch(200, "text/plain");
        }
        "/metrics" => {
            format_metrics_into(
                responder.scratch,
                ctx.static_telemetry,
                ctx.live,
                ctx.total_http_reqs,
                ctx.tls_reqs,
                h3_reqs_now,
                ctx.timeouts,
                ctx.ws_clients,
            );
            responder.respond_scratch(200, "text/plain; version=0.0.4; charset=utf-8");
        }
        "/api/status" => {
            responder.respond(200, "application/json", ctx.latest_snap_json.as_bytes());
        }
        "/api/last-crash" => {
            responder.respond(200, "application/json", ctx.last_crash_json.as_bytes());
        }
        #[cfg(feature = "qemu-exit")]
        "/bench/bulk" => {
            let bytes = parse_query_usize(req.raw_path, "bytes", BULK_BENCH_PAYLOAD.len())
                .clamp(1, BULK_BENCH_PAYLOAD.len());
            responder.respond(
                200,
                "application/octet-stream",
                &BULK_BENCH_PAYLOAD[..bytes],
            );
        }
        _ => {
            responder.respond(404, "text/plain", b"not found\n");
        }
    }
}

/// Handles inbound RFC 6455 WebSocket text frames (`"refresh"` pushes the
/// latest slide snapshot immediately).
pub fn handle_ws_text(msg: &str, reply: &mut WsReply<'_>, latest_ws_json: &str) {
    if msg.trim() == "refresh" {
        reply.send_text(latest_ws_json.as_bytes());
    }
}
