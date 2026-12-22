//! Pure-safe (`#![forbid(unsafe_code)]`) stock-ticker application implementing
//! [`MetalDirectNode`] and [`DirectCoreHandler`] on top of
//! [`glommio_metal_node::direct`], `actor-core`, and `journal-core`.

#![forbid(unsafe_code)]

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{fmt::Write as _, future::Future, pin::Pin};

use glommio_metal_node::{
    actor_host::{
        actor_core::{Actor, ActorContext, ExitReason, LocalRef, LocalReplyTo},
        spawn_local_actor,
    },
    direct::{
        DirectBlockDevice, DirectBootInfo, DirectControl, DirectCoreHandler, DirectIpEvent,
        DirectNetStats, DirectNodeConfig, DirectShutdownSummary, DirectTickResult, H3Request,
        H3Responder, HttpRequest, HttpResponder, IoTopologyPolicy, MetalDirectNode,
        MetalOneshotSender, MetalReceiver, MetalSender, MetalSerial, MetalTakeCell, WsReply,
        metal_oneshot, metal_unbounded_channel, now, yield_now,
    },
};
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, WAL_SEGMENT_HEADER_LEN, WalRecordKind, decode_segment_header,
    decode_single_frame, encode_event_frame, encode_segment_header,
};

use crate::{
    routes::{
        HealthFormatter, LISTEN_PORT, LiveTelemetry, RouteContext, RouteEffects, StaticTelemetry,
        TLS_LISTEN_PORT, handle_h3_request, handle_http_request, handle_ws_text,
    },
    ticker::{
        CoordinatorState, PartitionState, PartitionSummary, RuntimeMetadata, SLIDE_MS,
        SlideHistoryEntry, TICKER_UNIVERSE, TradeEvent, TradeGenerator,
    },
};

/// Base wall-clock epoch (Dec 2025, inside the 2025..2035 TLS certificate validity window).
const BASE_EPOCH_MS: u64 = 1_766_000_000_000;

/// Maximum 4 KiB pages scanned during cold-boot `journal-core` WAL recovery (1 MiB).
const WAL_RECOVERY_MAX_PAGES: u64 = 256;

/// Hardware watchdog heartbeat timeout in seconds (`i6300esb`).
const WATCHDOG_HEARTBEAT_SECS: u32 = 10;

/// Bare-metal zero-copy UDP quote/ping port (`:9000`).
const UDP_QUOTE_PORT: u16 = 9000;

/// Summary of `journal-core` WAL slides recovered from NVMe / VirtIO-Blk on boot.
struct WalRecoverySummary {
    frames_recovered: u64,
    last_seq: u64,
    next_page: u64,
    history: Vec<SlideHistoryEntry>,
}

/// Pure-safe `journal-core` CRC32C WAL store with cold-boot recovery over
/// [`DirectBlockDevice`].
struct WalStore {
    disk: Option<DirectBlockDevice>,
    next_page: u64,
    last_write_us: u64,
    max_write_us: u64,
}

impl WalStore {
    /// Reserves the final 4 KiB block page (`page_count - 1`) for the persistent
    /// crash-dump sector whenever the volume has at least 2 pages.
    #[inline]
    fn wal_page_limit(dev: &DirectBlockDevice) -> u64 {
        let total = dev.page_count();
        if total >= 2 { total - 1 } else { total }
    }

    fn open_and_recover(mut disk: Option<DirectBlockDevice>) -> (Self, WalRecoverySummary) {
        let mut recovered: Vec<(u64, u64, SlideHistoryEntry)> = Vec::new();
        let mut highest_seq = 0u64;
        let mut highest_page = 0u64;
        let mut total_pages = 0u64;

        if let Some(dev) = &mut disk {
            total_pages = Self::wal_page_limit(dev);
            let scan_pages = total_pages.min(WAL_RECOVERY_MAX_PAGES);
            let mut page_buf = [0u8; 4096];
            let mut wrapped = false;

            for page_idx in 0..scan_pages {
                if dev.read_page(page_idx, &mut page_buf).is_err() {
                    break;
                }
                if decode_segment_header(&page_buf).is_err() {
                    if page_idx == 0 || !wrapped {
                        break;
                    }
                    continue;
                }
                let Ok(frame) = decode_single_frame(
                    &page_buf[WAL_SEGMENT_HEADER_LEN..],
                    WAL_SEGMENT_HEADER_LEN,
                    DEFAULT_MAX_FRAME_BYTES,
                ) else {
                    if !wrapped {
                        break;
                    }
                    continue;
                };
                if frame.kind != WalRecordKind::Event || frame.persistence_id != "metal-ticker" {
                    continue;
                }
                if page_idx == 0 && frame.seq_nr > 1 {
                    wrapped = true;
                }
                if frame.seq_nr > highest_seq {
                    highest_seq = frame.seq_nr;
                    highest_page = page_idx;
                }
                if let Ok(payload_str) = core::str::from_utf8(frame.payload)
                    && let Some(entry) =
                        CoordinatorState::parse_wal_slide_summary(payload_str, frame.timestamp_ns)
                {
                    recovered.push((frame.seq_nr, page_idx, entry));
                }
            }
        }

        recovered.sort_by_key(|(seq, _, _)| *seq);
        let frames_recovered = recovered.len() as u64;
        let history: Vec<SlideHistoryEntry> = recovered.into_iter().map(|(_, _, e)| e).collect();
        let next_page = if highest_seq > 0 && total_pages > 0 {
            (highest_page + 1) % total_pages
        } else {
            0
        };

        let summary = WalRecoverySummary {
            frames_recovered,
            last_seq: highest_seq,
            next_page,
            history,
        };
        (
            Self {
                disk,
                next_page,
                last_write_us: 0,
                max_write_us: 0,
            },
            summary,
        )
    }

    fn label(&self) -> String {
        match &self.disk {
            Some(dev) => String::from(dev.label()),
            None => String::from("in-memory (no scratch WAL disk)"),
        }
    }

    fn append(&mut self, seq: u64, ts_ms: u64, payload: &[u8]) -> bool {
        let Some(dev) = &mut self.disk else {
            return false;
        };
        let total_pages = Self::wal_page_limit(dev);
        if total_pages == 0 {
            return false;
        }
        let mut frame = Vec::with_capacity(144);
        frame.extend_from_slice(&encode_segment_header());
        if encode_event_frame(
            "metal-ticker",
            seq,
            ts_ms,
            payload,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .is_err()
        {
            return false;
        }
        if self.next_page >= total_pages {
            self.next_page = 0;
        }
        let t0_ns = now().as_nanos();
        if dev.write_page_and_flush(self.next_page, &frame).is_ok() {
            let dt_us = now().as_nanos().saturating_sub(t0_ns) / 1_000;
            self.last_write_us = dt_us;
            self.max_write_us = self.max_write_us.max(dt_us);
            self.next_page = (self.next_page + 1) % total_pages;
            true
        } else {
            false
        }
    }

    #[cfg(feature = "qemu-exit")]
    fn bench_durable_wal(&mut self, pages: usize, qd: usize, use_fua: bool) -> String {
        let Some(dev) = &mut self.disk else {
            return String::from("{\"error\":\"no WAL disk\"}\n");
        };
        let pages = pages.clamp(1, 512);
        let qd = qd.clamp(1, 128);
        let total_pages = Self::wal_page_limit(dev);
        if total_pages <= 32 {
            return String::from("{\"error\":\"disk too small\"}\n");
        }
        let usable = (total_pages - 16).min(512);
        let effective_qd = if dev.is_nvme() { qd } else { 1 };
        let mut payload_buf = String::with_capacity(64);
        let t0_ns = now().as_nanos();
        let engine = if use_fua && dev.is_nvme() {
            "glommio-metal-nvme-fua"
        } else {
            "glommio-metal-nvme"
        };

        if use_fua && qd > 1 {
            let mut all_frames: Vec<Vec<u8>> =
                (0..pages).map(|_| Vec::with_capacity(144)).collect();
            for (idx, frame) in all_frames.iter_mut().enumerate() {
                let seq = (idx + 1) as u64;
                frame.extend_from_slice(&encode_segment_header());
                payload_buf.clear();
                let _ = write!(payload_buf, "slide={seq}:GLOM=10000:NVDA=9000:AAPL=8000");
                let _ = encode_event_frame(
                    "metal-ticker",
                    seq,
                    seq * 1_000_000,
                    payload_buf.as_bytes(),
                    DEFAULT_MAX_FRAME_BYTES,
                    frame,
                );
            }
            let refs: Vec<(u64, &[u8])> = all_frames
                .iter()
                .enumerate()
                .map(|(idx, frame)| (16 + ((idx as u64) % usable), frame.as_slice()))
                .collect();
            if dev.write_pages_pipelined_fua(&refs, qd).is_err() {
                return String::from("{\"error\":\"nvme pipelined fua failed\"}\n");
            }
        } else {
            let mut frames: Vec<Vec<u8>> = (0..qd).map(|_| Vec::with_capacity(144)).collect();
            let mut written = 0usize;
            while written < pages {
                let batch = (pages - written).min(qd);
                for (slot, frame) in frames.iter_mut().take(batch).enumerate() {
                    let idx = written + slot;
                    let seq = (idx + 1) as u64;
                    frame.clear();
                    frame.extend_from_slice(&encode_segment_header());
                    payload_buf.clear();
                    let _ = write!(payload_buf, "slide={seq}:GLOM=10000:NVDA=9000:AAPL=8000");
                    let _ = encode_event_frame(
                        "metal-ticker",
                        seq,
                        seq * 1_000_000,
                        payload_buf.as_bytes(),
                        DEFAULT_MAX_FRAME_BYTES,
                        frame,
                    );
                }
                if batch == 1 {
                    let page_idx = 16 + ((written as u64) % usable);
                    if dev.write_page_and_flush(page_idx, &frames[0]).is_err() {
                        return String::from("{\"error\":\"nvme write failed\"}\n");
                    }
                } else {
                    let mut refs: [(u64, &[u8]); 128] = [(0, &[]); 128];
                    for (slot, frame) in frames.iter().take(batch).enumerate() {
                        let page_idx = 16 + (((written + slot) as u64) % usable);
                        refs[slot] = (page_idx, frame.as_slice());
                    }
                    if dev.write_pages_and_flush(&refs[..batch]).is_err() {
                        return String::from("{\"error\":\"nvme batch write failed\"}\n");
                    }
                }
                written += batch;
            }
        }
        let elapsed_us = now().as_nanos().saturating_sub(t0_ns).div_ceil(1000).max(1);
        let iops = (pages as u64).saturating_mul(1_000_000) / elapsed_us;
        let avg_us = elapsed_us / (pages as u64);
        format!(
            "{{\"engine\":\"{engine}\",\"pages\":{pages},\"qd\":{qd},\"effective_qd\":{effective_qd},\"elapsed_us\":{elapsed_us},\"iops\":{iops},\"avg_us\":{avg_us}}}\n"
        )
    }
}

/// Messages processed locally by each core's `actor-core` [`PartitionActor`].
enum PartitionMsg {
    Trade(TradeEvent),
    Snapshot(LocalReplyTo<PartitionSummary>),
    Stop,
}

struct PartitionActor {
    state: PartitionState,
}

impl Actor for PartitionActor {
    type Msg = PartitionMsg;
    type Error = core::convert::Infallible;

    async fn handle(
        &mut self,
        msg: Self::Msg,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), Self::Error> {
        match msg {
            PartitionMsg::Trade(t) => self.state.ingest(&t),
            PartitionMsg::Snapshot(reply) => {
                let _ = reply.send(self.state.window_summary());
            }
            PartitionMsg::Stop => ctx.stop(),
        }
        Ok(())
    }
}

/// Cross-core commands sent from Core 0 to AP worker shards `1..N`.
pub enum ShardCmd {
    Trade(TradeEvent),
    Snapshot(MetalOneshotSender<PartitionSummary>),
    Stop,
}

/// Shared read-only configuration and AP channel handoff state across cores.
pub struct TickerShared {
    dedicated_io_core: bool,
    io_mode: &'static str,
    compute_shards: usize,
    static_telemetry: StaticTelemetry,
    last_crash_json: String,
    ap_rxs: Vec<MetalTakeCell<MetalReceiver<ShardCmd>>>,
}

type Part0Handle = (
    LocalRef<PartitionMsg>,
    Pin<Box<dyn Future<Output = ExitReason>>>,
);

/// Lock-free Core 0 stock-ticker protocol + partition coordinator handler.
pub struct TickerPrimaryHandler {
    dedicated_io_core: bool,
    compute_shards: usize,
    nic_driver: &'static str,
    mac: [u8; 6],
    io_mode: &'static str,
    net_queues: usize,
    msix_on: bool,
    tx_csum_on: bool,
    tls_on: bool,
    online_cores: usize,
    static_telemetry: StaticTelemetry,
    health_fmt: HealthFormatter,
    last_crash_json: String,
    wal: WalStore,
    generator: TradeGenerator,
    coord: CoordinatorState,
    ap_txs: Vec<MetalSender<ShardCmd>>,
    part0: Option<Part0Handle>,
    latest_snap_json: String,
    latest_ws_json: String,
    last_trade_ms: u64,
    last_slide_ms: u64,
    banner_printed: bool,
    had_injected_trades: bool,
    udp_pong_bytes: Vec<u8>,
    udp_health_buf: String,
}

impl TickerPrimaryHandler {
    #[inline]
    fn dispatch_trade(&self, trade: TradeEvent) {
        let p = trade.partition % self.compute_shards;
        if let Some((ref part0_ref, _)) = self.part0 {
            if p == 0 {
                let _ = part0_ref.try_tell(PartitionMsg::Trade(trade));
            } else if let Some(tx) = self.ap_txs.get(p - 1) {
                let _ = tx.try_send(ShardCmd::Trade(trade));
            }
        } else if let Some(tx) = self.ap_txs.get(p) {
            let _ = tx.try_send(ShardCmd::Trade(trade));
        }
    }

    async fn collect_summaries(&self) -> Vec<PartitionSummary> {
        let mut rxs = Vec::with_capacity(self.ap_txs.len());
        for tx in &self.ap_txs {
            let (rtx, rrx) = metal_oneshot();
            let _ = tx.try_send(ShardCmd::Snapshot(rtx));
            rxs.push(rrx);
        }
        let mut summaries = Vec::with_capacity(self.compute_shards);
        if let Some((ref part0_ref, _)) = self.part0
            && let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await
        {
            summaries.push(s0);
        }
        for rrx in rxs {
            if let Ok(summary) = rrx.await {
                summaries.push(summary);
            }
        }
        summaries
    }

    #[inline]
    fn live_telemetry<'a>(&self, stats: &'a DirectNetStats<'a>) -> LiveTelemetry<'a> {
        LiveTelemetry {
            ip: stats.ip,
            uptime_ms: stats.uptime_ms,
            rx_packets: stats.rx_packets,
            tx_packets: stats.tx_packets,
            doorbell_rings: stats.doorbell_rings,
            irq_count: stats.irq_count,
            ipi_irqs: stats.ipi_irqs,
            tx_drops: stats.tx_drops,
            udp_rx: stats.udp_rx,
            udp_tx: stats.udp_tx,
            wdt_pets: stats.wdt_pets,
            reports_published: self.coord.reports_published,
            wal_frames_persisted: self.coord.wal_frames_persisted,
            wal_frames_recovered: self.coord.wal_frames_recovered,
            wal_last_write_us: self.wal.last_write_us,
            wal_max_write_us: self.wal.max_write_us,
            trades_total: self.coord.trades_generated + self.coord.trades_injected,
        }
    }
}

impl DirectCoreHandler for TickerPrimaryHandler {
    async fn on_core0_startup(&mut self) {
        if !self.dedicated_io_core {
            let (actor_ref, task) = spawn_local_actor(0, 1024, || PartitionActor {
                state: PartitionState::new(0),
            });
            self.part0 = Some((actor_ref, Box::pin(task)));
        }

        // Pre-warm every universe symbol and every compute shard on boot.
        let seed_rounds = TICKER_UNIVERSE.len().max(self.compute_shards);
        for i in 0..seed_rounds {
            let mut t = self.generator.trade_for_universe_idx(i, BASE_EPOCH_MS);
            t.partition = i % self.compute_shards;
            self.coord.trades_generated += 1;
            self.dispatch_trade(t);
        }
        for _ in 0..48 {
            let t = self.generator.next_trade(BASE_EPOCH_MS);
            self.coord.trades_generated += 1;
            self.dispatch_trade(t);
        }
        yield_now().await;

        let init_summaries = self.collect_summaries().await;
        let wal_msg = self.coord.publish_slide(&init_summaries, BASE_EPOCH_MS);
        if self
            .wal
            .append(self.coord.reports_published, BASE_EPOCH_MS, wal_msg.as_bytes())
        {
            self.coord.wal_frames_persisted += 1;
        }
        self.latest_snap_json = self.coord.to_snapshot_json();
        self.latest_ws_json = self.coord.to_ws_event_json();
    }

    fn on_ip_change(&mut self, event: &DirectIpEvent) {
        let msix_label = if self.msix_on { "MSI-X" } else { "poll" };
        match event {
            DirectIpEvent::DhcpConfigured { ip, cidr, router } => {
                self.coord.meta.net_desc = format!(
                    "{} ({ip}, {}, {}q, {msix_label}, tx_csum={}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT} / mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                    self.nic_driver,
                    self.io_mode,
                    self.net_queues,
                    self.tx_csum_on,
                    self.mac[0],
                    self.mac[1],
                    self.mac[2],
                    self.mac[3],
                    self.mac[4],
                    self.mac[5],
                );
                if !self.banner_printed {
                    self.banner_printed = true;
                    let mut s = MetalSerial::new();
                    let _ = writeln!(
                        s,
                        "[metal-ticker] DHCPv4 lease acquired: {cidr} (gw={router})"
                    );
                    let _ = writeln!(
                        s,
                        "[metal-ticker] READY http://{ip}:{LISTEN_PORT}/ https://{ip}:{TLS_LISTEN_PORT}/ udp://{ip}:{UDP_QUOTE_PORT} (cores={}, compute_shards={}, io_mode={}, net_q={}, tx_csum={}, driver={}, msix={}, tls={}, wal={})",
                        self.online_cores,
                        self.compute_shards,
                        self.io_mode,
                        self.net_queues,
                        self.tx_csum_on,
                        self.nic_driver,
                        self.msix_on,
                        self.tls_on,
                        self.wal.label(),
                    );
                }
            }
            DirectIpEvent::StaticFallback { ip, .. } => {
                self.coord.meta.net_desc = format!(
                    "{} ({ip} static fallback, {}, {}q, tx_csum={}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT})",
                    self.nic_driver, self.io_mode, self.net_queues, self.tx_csum_on,
                );
                if !self.banner_printed {
                    self.banner_printed = true;
                    let mut s = MetalSerial::new();
                    let _ = writeln!(
                        s,
                        "[metal-ticker] READY http://{ip}:{LISTEN_PORT}/ https://{ip}:{TLS_LISTEN_PORT}/ udp://{ip}:{UDP_QUOTE_PORT} (cores={}, compute_shards={}, io_mode={}, net_q={}, tx_csum={}, driver={}, msix={}, tls={}, fallback)",
                        self.online_cores,
                        self.compute_shards,
                        self.io_mode,
                        self.net_queues,
                        self.tx_csum_on,
                        self.nic_driver,
                        self.msix_on,
                        self.tls_on,
                    );
                }
            }
            DirectIpEvent::DhcpDeconfigured => {}
        }
    }

    fn on_udp(
        &mut self,
        payload: &[u8],
        stats: &DirectNetStats<'_>,
        reply_out: &mut Vec<u8>,
    ) -> bool {
        let req = core::str::from_utf8(payload).unwrap_or("").trim();
        if req.eq_ignore_ascii_case("PING") {
            reply_out.extend_from_slice(&self.udp_pong_bytes);
        } else if req.eq_ignore_ascii_case("HEALTH") {
            let live = self.live_telemetry(stats);
            self.health_fmt.format_into(
                &mut self.udp_health_buf,
                &live,
                stats.tls_reqs,
                stats.h3_reqs,
                stats.timeouts,
                stats.ws_clients,
            );
            reply_out.extend_from_slice(self.udp_health_buf.as_bytes());
        } else if let Some(rep) = &self.coord.latest_report
            && let Some(top1) = rep.top.first()
        {
            let msg = format!(
                "QUOTE leader={} vol={} vwap_cents={} reports={} core=0\n",
                top1.ticker, top1.volume, top1.vwap_cents, self.coord.reports_published
            );
            reply_out.extend_from_slice(msg.as_bytes());
        } else {
            let msg = format!(
                "QUOTE pending reports={} core=0\n",
                self.coord.reports_published
            );
            reply_out.extend_from_slice(msg.as_bytes());
        }
        true
    }

    fn on_http(
        &mut self,
        req: HttpRequest<'_>,
        responder: &mut HttpResponder<'_>,
        stats: &DirectNetStats<'_>,
        ctrl: &mut DirectControl,
    ) {
        let live = self.live_telemetry(stats);
        let route_ctx = RouteContext {
            static_telemetry: &self.static_telemetry,
            health_fmt: &self.health_fmt,
            live: &live,
            wall_ms: stats.wall_ms,
            compute_shards: self.compute_shards,
            latest_snap_json: &self.latest_snap_json,
            latest_ws_json: &self.latest_ws_json,
            last_crash_json: &self.last_crash_json,
            h3_reqs: stats.h3_reqs,
            total_http_reqs: stats.total_http_reqs,
            tls_reqs: stats.tls_reqs,
            timeouts: stats.timeouts,
            ws_clients: stats.ws_clients,
        };
        let mut effects = RouteEffects::default();
        handle_http_request(
            req,
            responder,
            &route_ctx,
            #[cfg(feature = "qemu-exit")]
            &mut |pages, qd, use_fua| self.wal.bench_durable_wal(pages, qd, use_fua),
            &mut effects,
        );
        if !effects.injected_trades.is_empty() {
            self.had_injected_trades = true;
            for trade in effects.injected_trades {
                self.coord.trades_injected += 1;
                self.dispatch_trade(trade);
            }
        }
        if effects.shutdown_requested {
            ctrl.request_shutdown();
        }
        #[cfg(feature = "qemu-exit")]
        if effects.wx_fault_requested {
            ctrl.request_wx_fault();
        }
    }

    fn on_ws_text(&mut self, msg: &str, reply: &mut WsReply<'_>) {
        handle_ws_text(msg, reply, &self.latest_ws_json);
    }

    fn on_h3(
        &mut self,
        req: H3Request<'_>,
        responder: &mut H3Responder<'_>,
        stats: &DirectNetStats<'_>,
        h3_reqs_now: u64,
    ) {
        let live = self.live_telemetry(stats);
        let route_ctx = RouteContext {
            static_telemetry: &self.static_telemetry,
            health_fmt: &self.health_fmt,
            live: &live,
            wall_ms: stats.wall_ms,
            compute_shards: self.compute_shards,
            latest_snap_json: &self.latest_snap_json,
            latest_ws_json: &self.latest_ws_json,
            last_crash_json: &self.last_crash_json,
            h3_reqs: stats.h3_reqs,
            total_http_reqs: stats.total_http_reqs,
            tls_reqs: stats.tls_reqs,
            timeouts: stats.timeouts,
            ws_clients: stats.ws_clients,
        };
        handle_h3_request(req, responder, &route_ctx, h3_reqs_now);
    }

    async fn on_core0_tick(
        &mut self,
        stats: &DirectNetStats<'_>,
        ws_broadcast: &mut Option<String>,
    ) -> DirectTickResult {
        let had_work = core::mem::take(&mut self.had_injected_trades);
        let uptime_ms = stats.uptime_ms;
        let wall_ms = stats.wall_ms;

        // Emit synthetic trades every 100 ms across all compute shards.
        if uptime_ms.saturating_sub(self.last_trade_ms) >= 100 {
            self.last_trade_ms = uptime_ms;
            for _ in 0..8 {
                let t = self.generator.next_trade(wall_ms);
                self.coord.trades_generated += 1;
                self.dispatch_trade(t);
            }
        }

        // Every 1s: parallel cross-core snapshot + pipelined WAL + WS/WSS broadcast.
        if uptime_ms.saturating_sub(self.last_slide_ms) >= SLIDE_MS {
            self.last_slide_ms = uptime_ms;
            let summaries = self.collect_summaries().await;
            let wal_summary = self.coord.publish_slide(&summaries, wall_ms);
            if self
                .wal
                .append(self.coord.reports_published, wall_ms, wal_summary.as_bytes())
            {
                self.coord.wal_frames_persisted += 1;
            }
            self.latest_snap_json = self.coord.to_snapshot_json();
            self.latest_ws_json = self.coord.to_ws_event_json();
            *ws_broadcast = Some(self.latest_ws_json.clone());
        }

        let next_trade_ms = 100u64.saturating_sub(uptime_ms.saturating_sub(self.last_trade_ms));
        let next_slide_ms = SLIDE_MS.saturating_sub(uptime_ms.saturating_sub(self.last_slide_ms));
        DirectTickResult {
            had_work,
            next_wake_ms: Some(next_trade_ms.min(next_slide_ms)),
        }
    }

    async fn on_core0_shutdown(&mut self) -> u64 {
        for tx in &self.ap_txs {
            let _ = tx.try_send(ShardCmd::Stop);
        }
        self.ap_txs.clear();
        if let Some((part0_ref, part0_task)) = self.part0.take() {
            let _ = part0_ref.tell(PartitionMsg::Stop).await;
            let exit = part0_task.await;
            debug_assert_eq!(exit, ExitReason::Normal);
        }
        self.coord.reports_published
    }
}

/// Lock-free secondary AP RSS network worker handler (`1..Q`).
pub struct TickerApHandler {
    shard_idx: usize,
    queue_index: usize,
    compute_shards: usize,
    static_telemetry: StaticTelemetry,
    health_fmt: HealthFormatter,
    last_crash_json: String,
    empty_snap: String,
    pong_bytes: Vec<u8>,
    #[cfg(feature = "qemu-exit")]
    local_wal: WalStore,
}

impl TickerApHandler {
    #[inline]
    fn live_telemetry<'a>(stats: &'a DirectNetStats<'a>) -> LiveTelemetry<'a> {
        LiveTelemetry {
            ip: stats.ip,
            uptime_ms: stats.uptime_ms,
            rx_packets: stats.rx_packets,
            tx_packets: stats.tx_packets,
            doorbell_rings: stats.doorbell_rings,
            irq_count: stats.irq_count,
            ipi_irqs: stats.ipi_irqs,
            tx_drops: stats.tx_drops,
            udp_rx: stats.udp_rx,
            udp_tx: stats.udp_tx,
            wdt_pets: 0,
            reports_published: 1,
            wal_frames_persisted: 1,
            wal_frames_recovered: 0,
            wal_last_write_us: 0,
            wal_max_write_us: 0,
            trades_total: 0,
        }
    }
}

impl DirectCoreHandler for TickerApHandler {
    fn on_udp(
        &mut self,
        payload: &[u8],
        stats: &DirectNetStats<'_>,
        reply_out: &mut Vec<u8>,
    ) -> bool {
        let cmd = core::str::from_utf8(payload).unwrap_or("").trim();
        if cmd.eq_ignore_ascii_case("PING") {
            reply_out.extend_from_slice(&self.pong_bytes);
        } else {
            let msg = format!(
                "OK core={} queue={} rx={}\n",
                self.shard_idx, self.queue_index, stats.rx_packets
            );
            reply_out.extend_from_slice(msg.as_bytes());
        }
        true
    }

    fn on_http(
        &mut self,
        req: HttpRequest<'_>,
        responder: &mut HttpResponder<'_>,
        stats: &DirectNetStats<'_>,
        ctrl: &mut DirectControl,
    ) {
        let live = Self::live_telemetry(stats);
        let route_ctx = RouteContext {
            static_telemetry: &self.static_telemetry,
            health_fmt: &self.health_fmt,
            live: &live,
            wall_ms: stats.wall_ms,
            compute_shards: self.compute_shards,
            latest_snap_json: &self.empty_snap,
            latest_ws_json: &self.empty_snap,
            last_crash_json: &self.last_crash_json,
            h3_reqs: stats.h3_reqs,
            total_http_reqs: stats.total_http_reqs,
            tls_reqs: stats.tls_reqs,
            timeouts: stats.timeouts,
            ws_clients: stats.ws_clients,
        };
        let mut effects = RouteEffects::default();
        handle_http_request(
            req,
            responder,
            &route_ctx,
            #[cfg(feature = "qemu-exit")]
            &mut |pages, qd, use_fua| self.local_wal.bench_durable_wal(pages, qd, use_fua),
            &mut effects,
        );
        if effects.shutdown_requested {
            ctrl.request_shutdown();
        }
    }

    fn on_ws_text(&mut self, msg: &str, reply: &mut WsReply<'_>) {
        handle_ws_text(msg, reply, &self.empty_snap);
    }

    fn on_h3(
        &mut self,
        req: H3Request<'_>,
        responder: &mut H3Responder<'_>,
        stats: &DirectNetStats<'_>,
        h3_reqs_now: u64,
    ) {
        let live = Self::live_telemetry(stats);
        let route_ctx = RouteContext {
            static_telemetry: &self.static_telemetry,
            health_fmt: &self.health_fmt,
            live: &live,
            wall_ms: stats.wall_ms,
            compute_shards: self.compute_shards,
            latest_snap_json: &self.empty_snap,
            latest_ws_json: &self.empty_snap,
            last_crash_json: &self.last_crash_json,
            h3_reqs: stats.h3_reqs,
            total_http_reqs: stats.total_http_reqs,
            tls_reqs: stats.tls_reqs,
            timeouts: stats.timeouts,
            ws_clients: stats.ws_clients,
        };
        handle_h3_request(req, responder, &route_ctx, h3_reqs_now);
    }
}

/// Top-level `glommio-metal-ticker` direct node factory.
pub struct TickerNode;

impl MetalDirectNode for TickerNode {
    type Shared = TickerShared;
    type PrimaryHandler = TickerPrimaryHandler;
    type ApHandler = TickerApHandler;

    fn config(&self) -> DirectNodeConfig {
        DirectNodeConfig {
            log_tag: "metal-ticker",
            io_policy: IoTopologyPolicy::Auto,
            watchdog_secs: WATCHDOG_HEARTBEAT_SECS,
            base_epoch_ms: BASE_EPOCH_MS,
            http_port: LISTEN_PORT,
            tls_port: TLS_LISTEN_PORT,
            udp_port: Some(UDP_QUOTE_PORT),
            http_slots_primary: 32,
            tls_slots_primary: 8,
            http_slots_ap: 16,
            tls_slots_ap: 4,
            enable_tls: true,
            enable_h3: true,
            tls_hostname: "glommio-metal-ticker.local",
            tls_san_ipv4s: &[[127, 0, 0, 1], [10, 0, 2, 15]],
            use_default_fallback_ipv4: true,
            ..DirectNodeConfig::default()
        }
    }

    fn init(self, info: DirectBootInfo) -> (Arc<Self::Shared>, Self::PrimaryHandler) {
        let (wal, recovery) = WalStore::open_and_recover(info.primary_block);
        let wal_label = wal.label();
        {
            let mut serial = MetalSerial::new();
            let _ = writeln!(
                serial,
                "[metal-ticker] WAL={wal_label} (recovered={} slides, last_seq={}, next_page={})",
                recovery.frames_recovered, recovery.last_seq, recovery.next_page
            );
        }

        let static_telemetry = StaticTelemetry {
            nic_driver: info.nic_driver,
            io_mode: info.io_mode,
            net_queues: info.net_queues,
            tx_csum_on: info.tx_csum_on,
            online_cores: info.online_cores,
            compute_shards: info.compute_shards,
            rss_workers_count: info.rss_workers_count,
            free_ram_bytes: info.free_ram_bytes,
            msix_on: info.msix_on,
            tls_on: info.tls_on,
            udp_port: UDP_QUOTE_PORT,
            crash_recovered_flag: u64::from(info.crash_recovered),
        };
        let health_fmt = HealthFormatter::new(&static_telemetry);

        let msix_label = if info.msix_on { "MSI-X" } else { "poll" };
        let meta = RuntimeMetadata {
            net_desc: format!(
                "{} ({}, {}q, {msix_label}, tx_csum={}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT}, DHCP pending)",
                info.nic_driver, info.io_mode, info.net_queues, info.tx_csum_on
            ),
            storage_desc: wal_label,
            allocator_desc: format!(
                "shardheap ({} cores, {} MiB phys, W^X)",
                info.online_cores,
                info.free_ram_bytes / (1024 * 1024)
            ),
            target_desc: format!(
                "{} (zero-Linux, {}vCPU, {})",
                if cfg!(target_arch = "aarch64") {
                    "aarch64-unknown-uefi"
                } else {
                    "x86_64-unknown-uefi"
                },
                info.online_cores,
                info.io_mode
            ),
        };

        let mut coord = CoordinatorState::new(meta, info.compute_shards, info.compute_apic_ids);
        if recovery.frames_recovered > 0 {
            coord.restore_from_wal(
                recovery.frames_recovered,
                recovery.last_seq,
                recovery.history,
            );
        }
        let generator = TradeGenerator::new(info.rng_seed, info.compute_shards);

        let mut ap_txs = Vec::with_capacity(info.aps_online);
        let mut ap_rxs = Vec::with_capacity(info.aps_online);
        for _ in 0..info.aps_online {
            let (tx, rx) = metal_unbounded_channel::<ShardCmd>();
            ap_txs.push(tx);
            ap_rxs.push(MetalTakeCell::new(rx));
        }

        let shared = Arc::new(TickerShared {
            dedicated_io_core: info.dedicated_io_core,
            io_mode: info.io_mode,
            compute_shards: info.compute_shards,
            static_telemetry,
            last_crash_json: info.last_crash_json.clone(),
            ap_rxs,
        });

        let udp_pong_bytes = format!(
            "PONG core=0 driver={} io_mode={} tx_csum={}\n",
            info.nic_driver, info.io_mode, info.tx_csum_on
        )
        .into_bytes();

        let primary = TickerPrimaryHandler {
            dedicated_io_core: info.dedicated_io_core,
            compute_shards: info.compute_shards,
            nic_driver: info.nic_driver,
            mac: info.mac,
            io_mode: info.io_mode,
            net_queues: info.net_queues,
            msix_on: info.msix_on,
            tx_csum_on: info.tx_csum_on,
            tls_on: info.tls_on,
            online_cores: info.online_cores,
            static_telemetry,
            health_fmt,
            last_crash_json: info.last_crash_json,
            wal,
            generator,
            coord,
            ap_txs,
            part0: None,
            latest_snap_json: String::new(),
            latest_ws_json: String::new(),
            last_trade_ms: 0,
            last_slide_ms: 0,
            banner_printed: false,
            had_injected_trades: false,
            udp_pong_bytes,
            udp_health_buf: String::with_capacity(384),
        };

        (shared, primary)
    }

    fn build_ap_handler(
        shared: &Arc<Self::Shared>,
        shard_idx: usize,
        _ap_slot: usize,
        queue_index: usize,
        driver_name: &'static str,
        tx_csum: bool,
        wal_dev: Option<DirectBlockDevice>,
    ) -> Self::ApHandler {
        let io_mode = shared.io_mode;
        #[cfg(not(feature = "qemu-exit"))]
        let _ = wal_dev;

        TickerApHandler {
            shard_idx,
            queue_index,
            compute_shards: shared.compute_shards,
            static_telemetry: shared.static_telemetry,
            health_fmt: HealthFormatter::new(&shared.static_telemetry),
            last_crash_json: shared.last_crash_json.clone(),
            empty_snap: format!(
                "{{\"core\":{shard_idx},\"queue\":{queue_index},\"io_mode\":\"{io_mode}\"}}\n"
            ),
            pong_bytes: format!(
                "PONG core={shard_idx} driver={driver_name} io_mode={io_mode} tx_csum={tx_csum}\n"
            )
            .into_bytes(),
            #[cfg(feature = "qemu-exit")]
            local_wal: WalStore {
                disk: wal_dev,
                next_page: 0,
                last_write_us: 0,
                max_write_us: 0,
            },
        }
    }

    async fn run_ap_background(
        shared: Arc<Self::Shared>,
        shard_idx: usize,
        ap_slot: usize,
        _alloc_shard_ptr: usize,
    ) {
        let partition_id = if shared.dedicated_io_core {
            ap_slot
        } else {
            shard_idx
        };
        let (actor_ref, actor_task) =
            spawn_local_actor(partition_id as u16, 1024, move || PartitionActor {
                state: PartitionState::new(partition_id),
            });

        let mut rx = shared.ap_rxs[ap_slot]
            .take()
            .expect("exclusive AP channel receiver");
        let mut batch = Vec::with_capacity(64);

        loop {
            batch.clear();
            if rx.recv_batch(&mut batch).await == 0 {
                break;
            }
            let mut stop = false;
            for cmd in batch.drain(..) {
                match cmd {
                    ShardCmd::Trade(t) => {
                        let _ = actor_ref.try_tell(PartitionMsg::Trade(t));
                    }
                    ShardCmd::Snapshot(reply) => {
                        let summary = actor_ref
                            .ask(PartitionMsg::Snapshot)
                            .await
                            .unwrap_or_else(|_| PartitionState::new(partition_id).window_summary());
                        let _ = reply.send(summary);
                    }
                    ShardCmd::Stop => stop = true,
                }
            }
            if stop {
                break;
            }
        }

        let _ = actor_ref.tell(PartitionMsg::Stop).await;
        let _ = actor_task.await;
    }

    fn on_shutdown_summary(
        _shared: &Arc<Self::Shared>,
        summary: &DirectShutdownSummary,
        serial: &mut MetalSerial,
    ) {
        #[cfg(feature = "qemu-exit")]
        {
            if summary.per_queue_rx_pkts.len() > 1 {
                let mut per_q = String::from("[");
                let mut per_q_drops = String::from("[");
                for (idx, rx) in summary.per_queue_rx_pkts.iter().enumerate() {
                    if idx > 0 {
                        per_q.push(',');
                    }
                    let _ = write!(per_q, "{rx}");
                }
                for (idx, drops) in summary.per_queue_tx_drops.iter().enumerate() {
                    if idx > 0 {
                        per_q_drops.push(',');
                    }
                    let _ = write!(per_q_drops, "{drops}");
                }
                per_q.push(']');
                per_q_drops.push(']');
                let _ = writeln!(
                    serial,
                    "[metal-ticker] RSS per-queue rx_pkts={per_q} tx_drops={per_q_drops}"
                );
            }
            let _ = writeln!(
                serial,
                "[metal-ticker] shutdown summary: cores={}, compute_shards={}, ap_shards={}, io_mode={}, net_q={}, tx_csum={}, reports={}, tls_reqs={}, h3_reqs={}, udp_rx={}, timeouts={}, wdt_pets={}, crash_recovered={}, pkts={}/{}, doorbells={}, msix_irqs={}, ipi_irqs={}, tx_drops={}",
                summary.online_cores,
                summary.compute_shards,
                summary.distinct_ap_shards,
                summary.io_mode,
                summary.net_queues,
                summary.tx_csum_on,
                summary.app_metric,
                summary.total_tls_reqs,
                summary.total_h3_reqs,
                summary.total_udp_rx,
                summary.total_timeouts,
                summary.wdt_pets,
                summary.crash_recovered_flag,
                summary.total_rx_pkts,
                summary.total_tx_pkts,
                summary.total_doorbells,
                summary.total_msix_irqs,
                summary.total_ipi_irqs,
                summary.total_tx_drops,
            );
            let _ = writeln!(serial, "GLOMMIO_METAL_TICKER_SMOKE_PASS");
        }
        #[cfg(not(feature = "qemu-exit"))]
        let _ = (summary, serial);
    }
}
