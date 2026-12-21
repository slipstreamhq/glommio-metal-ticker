//! Bare-metal pure-Rust UEFI unikernel Top-10 stock ticker (`glommio-metal-ticker`).
//!
//! Boots directly from UEFI firmware (QEMU/KVM OVMF or AWS EC2 Nitro UEFI AMI)
//! with zero Linux kernel:
//! - Layer 0: `glommio-metal-hal` + `glommio-metal-shardheap` (`ShardAlloc`)
//! - Layer 1: `glommio-metal-runtime` (`MetalEarlyBoot` / `MetalKernel` W^X +
//!   dynamic N-core MADT SMP + `MetalChannel` / `MetalOneshot` Dekker IPIs +
//!   `spawn_local_actor`)
//! - Layer 2: `glommio-metal-drivers` (`MetalDevices::probe` for AWS ENA /
//!   VirtIO-Net MSI-X + VirtIO-RNG + pipelined NVMe / VirtIO-Blk
//!   `MetalBlockDevice` + `MetalNetStack` DHCPv4 / MSI-X NAPI reactor +
//!   pure-Rust `#![no_std]` TLS 1.3 over `rustls`)
//! - Layer 3: `ws-core` RFC 6455 WebSocket (WS + WSS) + `journal-core` CRC32C
//!   WAL persistence & cold-boot recovery + `actor-core` dynamic N-core
//!   `PartitionActor` shards serving `http://<ip>:8080/` and `https://<ip>:8443/`

#![no_std]
#![no_main]

extern crate alloc;

mod h3_server;
mod http_ws;
mod ticker;

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::UnsafeCell,
    fmt::Write as _,
    panic::PanicInfo,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use actor_core::{Actor, ActorContext, ExitReason, LocalReplyTo};
use glommio_metal_drivers::{
    ConnTimeoutConfig, CrashDumpRecord, DEFAULT_NVME_DMA_PAGES, EcamRegion, HwAes128Gcm,
    IoTopologyPolicy, IpChange, MetalBlockDevice, MetalDevices, MetalNetPool, MetalNetWorkerSpec,
    MetalTimeProvider, MetalUdpSocket, NetStackConfig, NvmeCrashSink, ProbeConfig,
    build_tls13_server_config, collect_pci_mmio_ranges, generate_self_signed_ed25519,
    read_crash_sector, refresh_crypto_features, rustls::ServerConfig, seed_metal_rng,
};
use glommio_metal_hal::{
    DirectMapFrameProvider,
    addr::DirectMapOffset,
    frame_alloc::PhysFrameAllocator,
    tsc::TscCalibration,
    uefi_abi::{Handle, Status, SystemTable},
};
use glommio_metal_runtime::{
    CrashEvent, MetalOneshotSender, MetalReceiver, MetalTakeCell,
    boot::{
        MetalBootConfig, MetalEarlyBoot, MetalHeapHooks, MetalSerial, ShardContext, ipi_irq_count,
    },
    device_irq_vector, metal_oneshot, metal_unbounded_channel, now, set_crash_hook, spawn_local,
    spawn_local_actor, yield_now,
};
use glommio_metal_shardheap::{
    install as install_shardheap, install_clock as install_shardheap_clock, shardheap::ShardAlloc,
    with_frame_provider,
};
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, WAL_SEGMENT_HEADER_LEN, WalRecordKind, decode_segment_header,
    decode_single_frame, encode_event_frame, encode_segment_header,
};

use crate::{
    h3_server::H3Server,
    http_ws::{
        HttpWsServer, LISTEN_PORT, LiveTelemetry, StaticTelemetry, TLS_LISTEN_PORT,
        format_health_into,
    },
    ticker::{
        CoordinatorState, PartitionState, PartitionSummary, RuntimeMetadata, SLIDE_MS,
        SlideHistoryEntry, TICKER_UNIVERSE, TradeEvent, TradeGenerator,
    },
};

#[global_allocator]
static GLOBAL_ALLOC: ShardAlloc = ShardAlloc::new();

/// Base wall-clock epoch (Dec 2025, inside the 2025..2035 TLS certificate validity window).
const BASE_EPOCH_MS: u64 = 1_766_000_000_000;

/// Maximum 4 KiB pages scanned during cold-boot `journal-core` WAL recovery (1 MiB).
const WAL_RECOVERY_MAX_PAGES: u64 = 256;

/// Hardware watchdog heartbeat timeout in seconds (`i6300esb`).
const WATCHDOG_HEARTBEAT_SECS: u32 = 10;

/// Bare-metal zero-copy UDP quote/ping port (`:9000`).
const UDP_QUOTE_PORT: u16 = 9000;

/// Dedicated lock-free static slot holding the secondary NVMe crash-dump queue.
/// Written once on BSP before APs run and read at most once inside the
/// re-entrancy-guarded [`metal_crash_hook`].
struct CrashSinkSlot(UnsafeCell<Option<NvmeCrashSink>>);

// SAFETY: Populated once during single-threaded BSP init before `CRASH_SINK_READY`
// is published, and consumed at most once inside `glommio_metal_runtime::invoke_crash_hook`
// which enforces single-core exclusivity via an atomic `CRASH_IN_PROGRESS` guard.
unsafe impl Sync for CrashSinkSlot {}

static CRASH_SINK: CrashSinkSlot = CrashSinkSlot(UnsafeCell::new(None));
static CRASH_SINK_READY: AtomicBool = AtomicBool::new(false);
static LAST_UPTIME_MS: AtomicU64 = AtomicU64::new(0);

fn metal_crash_hook(ev: &CrashEvent<'_>) {
    if !CRASH_SINK_READY.load(Ordering::Acquire) {
        return;
    }
    let uptime_ms = LAST_UPTIME_MS.load(Ordering::Relaxed);
    let rec = CrashDumpRecord::from_runtime_event(ev, uptime_ms);
    // SAFETY: `invoke_crash_hook` guarantees single-entry execution and `CRASH_SINK_READY`
    // guarantees BSP finished writing `CRASH_SINK`.
    let maybe_sink = unsafe { &mut *CRASH_SINK.0.get() };
    if let Some(sink) = maybe_sink.as_mut() {
        let page = sink.crash_page_index();
        let ok = sink.write_crash_record(&rec);
        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[metal-ticker] crash dump persisted to NVMe page {page}: ok={ok}"
        );
    }
}

#[cfg(feature = "qemu-exit")]
fn qemu_exception_exit(code: u32) -> ! {
    // SAFETY: CPL 0 QEMU execution with `isa-debug-exit`.
    unsafe { glommio_metal_runtime::boot::qemu_exit(code) }
}

/// Read-only `.rdata` canary used exclusively by `GET /debug/wx-fault` under
/// feature `qemu-exit` to prove hardware `CR0.WP` + W^X `#PF` enforcement.
#[cfg(feature = "qemu-exit")]
static RODATA_CANARY: [u8; 64] = [0x5A; 64];

#[cfg(feature = "qemu-exit")]
fn trigger_wx_rodata_fault() -> ! {
    let addr = core::hint::black_box(RODATA_CANARY.as_ptr() as usize);
    // SAFETY: Intentional test-only write to a read-only `.rdata` page under
    // `qemu-exit` to verify hardware W^X fault handling (`#PF` on x86_64, EL1
    // Data Abort Permission Fault on aarch64) and NVMe crash-dump recovery.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov byte ptr [{}], 0", in(reg) addr, options(nostack));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("strb wzr, [{}]", in(reg) addr, options(nostack));
    }
    panic!("expected W^X fault on .rdata write did not trap");
}

fn format_last_crash_json(rec: Option<&CrashDumpRecord>) -> String {
    match rec {
        None => String::from("{\"recovered\":false}\n"),
        Some(r) => {
            let mut esc = String::with_capacity(r.message().len() + 16);
            for ch in r.message().chars() {
                match ch {
                    '"' => esc.push_str("\\\""),
                    '\\' => esc.push_str("\\\\"),
                    '\n' => esc.push_str("\\n"),
                    '\r' => {}
                    c if (c as u32) < 0x20 => {}
                    c => esc.push(c),
                }
            }
            format!(
                "{{\"recovered\":true,\"kind\":\"{}\",\"vector\":{},\"error_code\":{},\"apic_id\":{},\"rip\":\"{:#018x}\",\"rsp\":\"{:#018x}\",\"cr2\":\"{:#018x}\",\"cr3\":\"{:#018x}\",\"uptime_ms\":{},\"message\":\"{}\"}}\n",
                r.kind.as_str(),
                r.vector,
                r.error_code,
                r.apic_id,
                r.rip,
                r.rsp,
                r.cr2,
                r.cr3,
                r.uptime_ms,
                esc,
            )
        }
    }
}

fn tls_now_unix_secs() -> u64 {
    (BASE_EPOCH_MS / 1000).saturating_add(now().as_nanos() / 1_000_000_000)
}

/// Connects `glommio-metal-shardheap` to `glommio-metal-runtime::boot`.
#[derive(Clone, Copy)]
struct ShardHeapHooks;

impl MetalHeapHooks for ShardHeapHooks {
    unsafe fn install_heap(
        self,
        frames: PhysFrameAllocator<&'static mut [u64]>,
        direct_map: DirectMapOffset,
    ) {
        // SAFETY: Forwarded directly from `MetalEarlyBoot::enter_uefi` with identity-mapped RAM.
        unsafe { install_shardheap(frames, direct_map, None) };
    }

    fn with_frame_provider<R>(
        self,
        f: impl FnOnce(&mut DirectMapFrameProvider<'_, &'static mut [u64]>) -> R,
    ) -> R {
        with_frame_provider(f).expect("shardheap frame provider installed")
    }

    fn install_clock(self, cal: TscCalibration, boot_tsc: u64) {
        let _ = install_shardheap_clock(cal, boot_tsc);
    }

    fn park_current_core(self) {
        ShardAlloc::park_current_core();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    #[cfg(feature = "qemu-exit")]
    // SAFETY: Privileged QEMU execution (`isa-debug-exit` on x86_64, PSCI `SYSTEM_OFF` on aarch64).
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_exit(info, "metal-ticker", 0x11)
    }
    #[cfg(not(feature = "qemu-exit"))]
    // SAFETY: Privileged bare-metal execution with serial console accessible.
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_halt(info, "metal-ticker")
    }
}

/// Summary of `journal-core` WAL slides recovered from NVMe / VirtIO-Blk on boot.
struct WalRecoverySummary {
    frames_recovered: u64,
    last_seq: u64,
    next_page: u64,
    history: Vec<SlideHistoryEntry>,
}

/// Pure-safe `journal-core` CRC32C WAL store with cold-boot recovery over
/// [`MetalBlockDevice`].
///
/// Each 4 KiB block stores one self-contained, CRC32C-verified `journal-core`
/// segment header + event frame so recovery works cleanly across power loss and
/// ring-buffer wraparound.
struct WalStore {
    disk: Option<MetalBlockDevice>,
    next_page: u64,
    last_write_us: u64,
    max_write_us: u64,
}

impl WalStore {
    /// Reserves the final 4 KiB block page (`page_count - 1`) for the persistent
    /// crash-dump sector whenever the volume has at least 2 pages.
    #[inline]
    fn wal_page_limit(dev: &MetalBlockDevice) -> u64 {
        let total = dev.page_count();
        if total >= 2 { total - 1 } else { total }
    }

    fn open_and_recover(mut disk: Option<MetalBlockDevice>) -> (Self, WalRecoverySummary) {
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
            // Rolling continuous FUA pipeline across all `pages`: never drains
            // the NVMe queue to empty between batches.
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
enum ShardCmd {
    Trade(TradeEvent),
    Snapshot(MetalOneshotSender<PartitionSummary>),
    Stop,
}

struct RssWorkerStats {
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    doorbells: AtomicU64,
    msix_irqs: AtomicU64,
    tx_drops: AtomicU64,
    tls_reqs: AtomicU64,
    h3_reqs: AtomicU64,
    udp_rx: AtomicU64,
    timeouts: AtomicU64,
}

impl RssWorkerStats {
    fn new() -> Self {
        Self {
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            doorbells: AtomicU64::new(0),
            msix_irqs: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            tls_reqs: AtomicU64::new(0),
            h3_reqs: AtomicU64::new(0),
            udp_rx: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
        }
    }
}

struct TickerShared {
    dedicated_io_core: bool,
    io_mode: &'static str,
    compute_shards: usize,
    timeouts: ConnTimeoutConfig,
    static_telemetry: StaticTelemetry,
    tls_config: Arc<ServerConfig>,
    quic_cert_der: Vec<u8>,
    quic_key_der: Vec<u8>,
    last_crash_json: String,
    stop_rss_workers: AtomicBool,
    shutdown_requested: AtomicBool,
    ap_rxs: Vec<MetalTakeCell<MetalReceiver<ShardCmd>>>,
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_wal_devs: Vec<MetalTakeCell<MetalBlockDevice>>,
    rss_stats: Vec<RssWorkerStats>,
    ap_shard_ptrs: Vec<AtomicUsize>,
}

/// Per-core secondary RSS network task running lock-free HTTP/1.1 `:8080`,
/// TLS 1.3 `:8443`, and zero-copy UDP `:9000` on AP cores `1..Q` whenever
/// multi-queue RSS hardware (`mq-per-core` / `poll-mode`) is active.
async fn rss_net_worker_task(
    shard_idx: usize,
    ap_slot: usize,
    spec: MetalNetWorkerSpec,
    wal_dev: Option<MetalBlockDevice>,
    shared: Arc<TickerShared>,
) {
    let mut stack = spec.into_stack();
    let driver = stack.driver_name();
    let queue_index = stack.queue_index();
    let tx_csum = stack.tx_csum_offload();
    let io_mode = shared.io_mode;
    let mut udp = MetalUdpSocket::bind(stack.sockets_mut(), UDP_QUOTE_PORT, 64, 64)
        .expect("bind AP RSS UDP :9000");
    let mut h3_server = H3Server::bind(
        stack.sockets_mut(),
        shard_idx as u8,
        128,
        shared.quic_cert_der.clone(),
        &shared.quic_key_der,
        shared.static_telemetry,
    );
    let mut server = HttpWsServer::with_slot_counts(
        stack.sockets_mut(),
        Some(Arc::clone(&shared.tls_config)),
        shared.timeouts,
        shared.static_telemetry,
        16,
        4,
    );
    #[cfg(feature = "qemu-exit")]
    let mut local_wal = WalStore {
        disk: wal_dev,
        next_page: 0,
        last_write_us: 0,
        max_write_us: 0,
    };
    #[cfg(not(feature = "qemu-exit"))]
    let _ = wal_dev;

    let pong_bytes =
        format!("PONG core={shard_idx} driver={driver} io_mode={io_mode} tx_csum={tx_csum}\n")
            .into_bytes();
    let mut replies: Vec<(smoltcp::wire::IpEndpoint, Option<String>)> = Vec::with_capacity(32);
    let mut leased_ip_str = stack
        .leased_ip()
        .map(|c| format!("{}", c.address()))
        .unwrap_or_else(|| String::from("pending"));
    let empty_snap =
        format!("{{\"core\":{shard_idx},\"queue\":{queue_index},\"io_mode\":\"{io_mode}\"}}\n");

    while !shared.stop_rss_workers.load(Ordering::Acquire) {
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        let uptime_ms = polled.uptime_ms;
        let wall_ms = BASE_EPOCH_MS.saturating_add(uptime_ms);

        if let Some(change) = polled.ip_change {
            match change {
                IpChange::DhcpConfigured { cidr, .. } | IpChange::StaticFallback { cidr, .. } => {
                    leased_ip_str.clear();
                    let _ = write!(leased_ip_str, "{}", cidr.address());
                }
                IpChange::DhcpDeconfigured => {
                    leased_ip_str.clear();
                    leased_ip_str.push_str("pending");
                }
            }
        }

        let rx_pkts = stack.rx_packets();
        replies.clear();
        while let Some((ep, resp)) = udp.try_recv_in_place(stack.sockets_mut(), |data, ep| {
            let cmd = core::str::from_utf8(data).unwrap_or("").trim();
            if cmd.eq_ignore_ascii_case("PING") {
                (ep, None)
            } else {
                (
                    ep,
                    Some(format!(
                        "OK core={shard_idx} queue={queue_index} rx={rx_pkts}\n"
                    )),
                )
            }
        }) {
            replies.push((ep, resp));
        }
        let udp_rx_delta = replies.len() as u64;
        let had_udp = udp_rx_delta > 0;
        for (ep, reply) in replies.drain(..) {
            match reply {
                None => {
                    let _ = udp.try_send(stack.sockets_mut(), ep, &pong_bytes);
                }
                Some(custom) => {
                    let _ = udp.try_send(stack.sockets_mut(), ep, custom.as_bytes());
                }
            }
        }

        let live = LiveTelemetry {
            ip: &leased_ip_str,
            uptime_ms,
            rx_packets: stack.rx_packets(),
            tx_packets: stack.tx_packets(),
            doorbell_rings: stack.doorbell_rings(),
            irq_count: stack.irq_count(),
            ipi_irqs: ipi_irq_count(),
            tx_drops: stack.tx_drops(),
            udp_rx: udp.rx_datagrams(),
            udp_tx: udp.tx_datagrams(),
            wdt_pets: 0,
            reports_published: 1,
            wal_frames_persisted: 1,
            wal_frames_recovered: 0,
            wal_last_write_us: 0,
            wal_max_write_us: 0,
            trades_total: 0,
        };
        let now_us = now().as_nanos() / 1_000;
        let (h3_rx, h3_tx) = h3_server.poll(
            stack.sockets_mut(),
            now_us,
            &live,
            server.tls_requests_served(),
            server.timed_out_connections(),
            server.ws_client_count(),
            &empty_snap,
        );
        let had_h3 = h3_rx > 0 || h3_tx > 0;
        let scan_listeners = rx_delta > udp_rx_delta + h3_rx as u64;
        let fx = server.poll(
            stack.sockets_mut(),
            wall_ms,
            scan_listeners,
            shared.compute_shards,
            &empty_snap,
            &empty_snap,
            &live,
            &shared.last_crash_json,
            #[cfg(feature = "qemu-exit")]
            &mut |pages, qd, use_fua| local_wal.bench_durable_wal(pages, qd, use_fua),
        );
        if fx.shutdown_requested {
            shared.shutdown_requested.store(true, Ordering::Release);
        }

        let (_, flush_changed) = stack.flush_egress();
        if stack.has_rx_pending()
            || polled.socket_changed
            || flush_changed
            || had_udp
            || had_h3
            || fx.has_pending_work
            || polled.ip_change.is_some()
        {
            yield_now().await;
        } else {
            let mut wait_budget = Duration::from_millis(5);
            let now_us = now().as_nanos() / 1_000;
            if let Some(dl) = h3_server.next_timeout_us(now_us) {
                wait_budget = wait_budget.min(Duration::from_micros(dl.saturating_sub(now_us)));
            }
            stack.wait_for_activity(wait_budget).await;
        }
    }

    if let Some(st) = shared.rss_stats.get(ap_slot) {
        st.rx_packets.store(stack.rx_packets(), Ordering::Release);
        st.tx_packets.store(stack.tx_packets(), Ordering::Release);
        st.doorbells
            .store(stack.doorbell_rings(), Ordering::Release);
        st.msix_irqs.store(stack.irq_count(), Ordering::Release);
        st.tx_drops.store(stack.tx_drops(), Ordering::Release);
        st.tls_reqs
            .store(server.tls_requests_served(), Ordering::Release);
        st.h3_reqs
            .store(h3_server.requests_served(), Ordering::Release);
        st.udp_rx.store(udp.rx_datagrams(), Ordering::Release);
        st.timeouts
            .store(server.timed_out_connections(), Ordering::Release);
    }
}

/// Async entry executed concurrently on every discovered AP core (`1..N`).
async fn ap_shard_main(ctx: ShardContext, shared: Arc<TickerShared>) {
    let shard_idx = ctx.shard_index();
    let ap_slot = shard_idx - 1;
    let partition_id = if shared.dedicated_io_core {
        ap_slot
    } else {
        shard_idx
    };
    let (actor_ref, actor_task) =
        spawn_local_actor(partition_id as u16, 1024, move || PartitionActor {
            state: PartitionState::new(partition_id),
        });
    shared.ap_shard_ptrs[ap_slot].store(ctx.alloc_shard_ptr(), Ordering::Release);

    let wal_dev = shared.ap_wal_devs.get(ap_slot).and_then(|c| c.take());
    let rss_task = shared
        .ap_net_workers
        .get(ap_slot)
        .and_then(|cell| cell.take())
        .map(|spec| {
            spawn_local(rss_net_worker_task(
                shard_idx,
                ap_slot,
                spec,
                wal_dev,
                Arc::clone(&shared),
            ))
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

    if let Some(task) = rss_task {
        task.await;
    }
    let _ = actor_ref.tell(PartitionMsg::Stop).await;
    let _ = actor_task.await;
}

/// UEFI firmware entry point.
///
/// # Safety
/// Must only be invoked by UEFI firmware with valid `image_handle` and `system_table`.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *const SystemTable,
) -> Status {
    // 1. Exit UEFI Boot Services, parse ACPI (MADT/SRAT/MCFG), and install `shardheap`.
    // SAFETY: Valid UEFI firmware handoff on the BSP at CPL 0 / EL1.
    let early = unsafe {
        MetalEarlyBoot::enter_uefi(
            image_handle,
            system_table,
            ShardHeapHooks,
            MetalBootConfig::default(),
        )
    };
    let mut serial = MetalSerial::new();
    let _ = writeln!(serial, "[metal-ticker] entered efi_main");

    // 2. Enumerate PCIe ECAM devices before CR3 switch so every 32/64-bit MMIO BAR
    //    is mapped uncacheable inside our hardened W^X page tables.
    let ecam_desc = *early
        .mcfg()
        .expect("ACPI MCFG missing (required for PCIe ECAM)")
        .regions()
        .first()
        .expect("MCFG has zero ECAM regions");
    // SAFETY: ACPI MCFG ECAM window is identity-mapped under UEFI.
    let ecam = unsafe { EcamRegion::new(ecam_desc, early.direct_map()) }.expect("map ECAM");
    let pci_devices = ecam.enumerate_devices();
    let pci_mmio = collect_pci_mmio_ranges(&pci_devices);

    // 3. Activate hardened W^X PE32+ page tables, calibrate TSC, install shared IDT/LAPIC,
    //    and dynamically boot every MADT AP core (`1..=64`).
    let kernel = early.harden_and_boot_smp(&pci_mmio);
    let hardened = kernel.hardened_report();
    let online_cores = kernel.online_cores();
    let aps_online = kernel.aps_online();
    let _ = writeln!(
        serial,
        "[metal-ticker] Hardened W^X CR3 active ({:?}, nx={}): code={}p, rodata={}p, data={}p, guards={}",
        hardened.pml4_phys,
        kernel.nx_active(),
        hardened.wx_code_pages,
        hardened.wx_rodata_pages,
        hardened.wx_data_pages,
        hardened.guard_pages_unmapped
    );
    let _ = writeln!(
        serial,
        "[metal-ticker] SMP online: {} cores (MADT={}, BSP APIC={}, APs={aps_online}, RAM={} MiB, PCIe={})",
        online_cores,
        kernel.topology().num_cores(),
        kernel.bsp_apic_id(),
        kernel.free_bytes() / (1024 * 1024),
        pci_devices.len()
    );

    // 4. Policy-driven PCIe auto-probe (`IoTopologyPolicy::Auto`):
    //    automatically selects `mq-per-core` (multi-queue RSS + per-core MSI-X),
    //    `sq-dedicated-io` (>= 8 cores with a 1-queue NIC, isolating IRQs on Core 0),
    //    or `sq-shared-bsp` (1..7 cores with a 1-queue NIC), plus VirtIO-RNG,
    //    pipelined PCIe NVMe / VirtIO-Blk WAL + dedicated NVMe crash sink, and
    //    optional Intel `i6300esb` hardware watchdog.
    let probe_cfg = ProbeConfig::default()
        .with_initial_seed(kernel.boot_tsc())
        .with_watchdog_heartbeat_secs(WATCHDOG_HEARTBEAT_SECS);
    let mut devices = kernel.with_frame_provider(|pages| {
        // SAFETY: All PCIe BARs mapped UC MMIO by `harden_and_boot_smp`; IDT active for `0x40..=0x7F`.
        unsafe {
            MetalDevices::probe_with_policy(
                &ecam,
                &pci_devices,
                kernel.direct_map(),
                pages,
                probe_cfg,
                IoTopologyPolicy::Auto,
                kernel.apic_ids(),
                device_irq_vector,
            )
        }
    });

    // Install zero-alloc NVMe crash-dump sink before launching APs so any panic or
    // CPU exception (#PF/#GP/#UD/#DF) persists a CRC32C record across reboot.
    let crash_sink_page = devices.crash_sink.as_ref().map(|s| s.crash_page_index());
    if let Some(sink) = devices.crash_sink.take() {
        // SAFETY: Single-threaded BSP setup before `CRASH_SINK_READY` is set.
        unsafe {
            *CRASH_SINK.0.get() = Some(sink);
        }
        CRASH_SINK_READY.store(true, Ordering::Release);
    }
    set_crash_hook(metal_crash_hook);
    #[cfg(feature = "qemu-exit")]
    glommio_metal_runtime::set_exception_exit_hook(qemu_exception_exit);

    let mut watchdog = devices.watchdog.take();
    if let Some(ref mut wdt) = watchdog {
        wdt.pet();
        let _ = writeln!(
            serial,
            "[metal-ticker] Watchdog=i6300esb armed (heartbeat={}s)",
            wdt.heartbeat_secs()
        );
    }

    let topology = devices.topology;
    let io_mode = topology.label();
    let net_queues = topology.net_queue_count;
    let dedicated_io_core = topology.is_dedicated_io_core();
    let compute_shards = topology.compute_core_indices.len().max(1);
    let primary_irq_slot = topology.net_irq_slots.first().copied().unwrap_or(0);
    let extra_nics = devices.extra_nics;

    let nic = devices
        .nic
        .expect("no supported NIC (AWS ENA or virtio-net) found on PCIe bus");
    let tx_csum_on = nic.tx_csum_offload();
    let _ = writeln!(
        serial,
        "[metal-ticker] NIC={} (msix={}, tx_csum={}, placement={:?}, rng_hw={})",
        nic.driver_name(),
        nic.msix_enabled(),
        tx_csum_on,
        devices.ena_tx_placement,
        devices.rng_hardware_seeded
    );
    let _ = writeln!(
        serial,
        "[metal-ticker] I/O topology: mode={io_mode}, net_q={net_queues}, nvme_q={}, io_core={}, compute_shards={compute_shards} (dedicated_io={dedicated_io_core}), crash_page={crash_sink_page:?}",
        topology.nvme_queue_count, topology.io_core_index
    );

    // Refresh runtime hardware crypto capabilities (now that CR4.OSXSAVE / XCR0
    // and AArch64 FP/SIMD are active), seed the pure-Rust TLS 1.3 CSPRNG, then
    // mint an ephemeral Ed25519 X.509 v3 server certificate for HTTPS/WSS `:8443`.
    let crypto_caps = refresh_crypto_features();
    let tls_preferred = if HwAes128Gcm::is_hardware_supported() {
        "AES-128-GCM"
    } else {
        "ChaCha20-Poly1305"
    };
    let mut seed_buf = [0u8; 24];
    seed_buf[0..8].copy_from_slice(&devices.rng_entropy.to_le_bytes());
    seed_buf[8..16].copy_from_slice(&kernel.boot_tsc().to_le_bytes());
    seed_buf[16..22].copy_from_slice(&nic.mac_address());
    seed_metal_rng(&seed_buf);
    let (cert_der, key_der) = generate_self_signed_ed25519(
        "glommio-metal-ticker.local",
        &[[127, 0, 0, 1], [10, 0, 2, 15]],
    );
    let quic_cert_der = cert_der.to_vec();
    let quic_key_der = key_der.secret_der().to_vec();
    let tls_cfg = build_tls13_server_config(
        vec![cert_der],
        key_der,
        Arc::new(MetalTimeProvider::new(tls_now_unix_secs)),
    )
    .expect("build pure-Rust no_std TLS 1.3 ServerConfig");
    let _ = writeln!(
        serial,
        "[metal-ticker] TLS 1.3 + QUIC/HTTP3 ready on tcp+udp :{TLS_LISTEN_PORT} (hw={crypto_caps}, preferred={tls_preferred}, Ed25519 + X25519)"
    );

    // Check reserved crash-dump sector (final 4 KiB block page) before WAL recovery.
    let mut block_dev = devices.block;
    let recovered_crash = block_dev.as_mut().and_then(read_crash_sector);
    let crash_recovered_flag: u64 = u64::from(recovered_crash.is_some());
    if let Some(ref rec) = recovered_crash {
        let _ = writeln!(
            serial,
            "[metal-ticker] RECOVERED PRIOR CRASH: kind={} vec={} err={:#x} apic={} rip={:#018x} cr2={:#018x} msg=\"{}\"",
            rec.kind.as_str(),
            rec.vector,
            rec.error_code,
            rec.apic_id,
            rec.rip,
            rec.cr2,
            rec.message()
        );
    }
    let last_crash_json = format_last_crash_json(recovered_crash.as_ref());

    // Open WAL block device and recover any CRC32C-verified slides from prior boots!
    let (mut wal, recovery) = WalStore::open_and_recover(block_dev);
    let wal_label = wal.label();
    let _ = writeln!(
        serial,
        "[metal-ticker] WAL={wal_label} (recovered={} slides, last_seq={}, next_page={})",
        recovery.frames_recovered, recovery.last_seq, recovery.next_page
    );

    #[cfg(feature = "qemu-exit")]
    let timeouts = ConnTimeoutConfig {
        tls_handshake_ms: 2_000,
        http_header_ms: 1_500,
        write_stall_ms: 5_000,
        ws_idle_ms: 30_000,
    };
    #[cfg(not(feature = "qemu-exit"))]
    let timeouts = ConnTimeoutConfig::default();

    let pool = MetalNetPool::from_devices(
        nic,
        extra_nics,
        &topology,
        NetStackConfig::new(devices.rng_entropy, primary_irq_slot),
    );
    let rss_workers_count = pool.workers.len();
    let mut net = pool.primary;
    let mut udp = MetalUdpSocket::bind(net.sockets_mut(), UDP_QUOTE_PORT, 64, 64)
        .expect("bind zero-copy UDP :9000");
    let free_ram_bytes = kernel.free_bytes();
    let static_telemetry = StaticTelemetry {
        nic_driver: net.driver_name(),
        io_mode,
        net_queues: usize::from(net_queues),
        tx_csum_on,
        online_cores,
        compute_shards,
        rss_workers_count,
        free_ram_bytes,
        msix_on: net.msix_enabled(),
        tls_on: true,
        udp_port: UDP_QUOTE_PORT,
        crash_recovered_flag,
    };
    let mut server = HttpWsServer::new(
        net.sockets_mut(),
        Some(Arc::clone(&tls_cfg)),
        timeouts,
        static_telemetry,
    );
    let mut h3_server = H3Server::bind(
        net.sockets_mut(),
        0,
        128,
        quic_cert_der.clone(),
        &quic_key_der,
        static_telemetry,
    );

    let msix_label = if net.msix_enabled() { "MSI-X" } else { "poll" };
    let meta = RuntimeMetadata {
        net_desc: format!(
            "{} ({io_mode}, {net_queues}q, {msix_label}, tx_csum={tx_csum_on}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT}, DHCP pending)",
            net.driver_name()
        ),
        storage_desc: wal_label,
        allocator_desc: format!(
            "shardheap ({} cores, {} MiB phys, W^X)",
            online_cores,
            kernel.free_bytes() / (1024 * 1024)
        ),
        target_desc: format!(
            "{} (zero-Linux, {online_cores}vCPU, {io_mode})",
            if cfg!(target_arch = "aarch64") {
                "aarch64-unknown-uefi"
            } else {
                "x86_64-unknown-uefi"
            }
        ),
    };
    let all_apic_ids = kernel.apic_ids();
    let compute_apic_ids: Vec<u32> = topology
        .compute_core_indices
        .iter()
        .map(|&core_idx| {
            all_apic_ids
                .get(core_idx)
                .copied()
                .unwrap_or(core_idx as u32)
        })
        .collect();
    let rng_seed = devices.rng_entropy;

    // 5. Wire cross-core `MetalChannel`s (and any secondary RSS `MetalNetWorkerSpec`s)
    //    for Cores `1..online_cores`, then launch the sharded `MetalExecutor` pool.
    let mut ap_txs = Vec::with_capacity(aps_online);
    let mut ap_rxs = Vec::with_capacity(aps_online);
    let mut ap_shard_ptrs = Vec::with_capacity(aps_online);
    for _ in 0..aps_online {
        let (tx, rx) = metal_unbounded_channel::<ShardCmd>();
        ap_txs.push(tx);
        ap_rxs.push(MetalTakeCell::new(rx));
        ap_shard_ptrs.push(AtomicUsize::new(0));
    }
    let ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>> =
        pool.workers.into_iter().map(MetalTakeCell::new).collect();
    let mut ap_wal_devs: Vec<MetalTakeCell<MetalBlockDevice>> = Vec::new();
    if rss_workers_count > 0 && !devices.extra_nvme_queues.is_empty() {
        let mut extra_qs = devices.extra_nvme_queues;
        kernel.with_frame_provider(|pages| {
            for (idx, q) in extra_qs.drain(..).take(rss_workers_count).enumerate() {
                let lbl = format!("PCIe NVMe (AP-RSS-{idx})");
                if let Some(dev) =
                    MetalBlockDevice::from_nvme_queue(q, pages, DEFAULT_NVME_DMA_PAGES, lbl)
                {
                    ap_wal_devs.push(MetalTakeCell::new(dev));
                }
            }
        });
    }
    let rss_stats: Vec<RssWorkerStats> = (0..rss_workers_count)
        .map(|_| RssWorkerStats::new())
        .collect();
    let shared = Arc::new(TickerShared {
        dedicated_io_core,
        io_mode,
        compute_shards,
        timeouts,
        static_telemetry,
        tls_config: tls_cfg,
        quic_cert_der,
        quic_key_der,
        last_crash_json: last_crash_json.clone(),
        stop_rss_workers: AtomicBool::new(false),
        shutdown_requested: AtomicBool::new(false),
        ap_rxs,
        ap_net_workers,
        ap_wal_devs,
        rss_stats,
        ap_shard_ptrs,
    });

    let (
        final_reports,
        final_tx_drops,
        final_msix_irqs,
        final_tls_reqs,
        final_h3_reqs,
        final_timeouts,
        final_wdt_pets,
        final_udp_rx,
        final_rx_pkts,
        final_tx_pkts,
        final_doorbells,
    ) = kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_shard_main,
        move |_ctx, bsp_shared| async move {
            let part0 = (!dedicated_io_core).then(|| {
                spawn_local_actor(0, 1024, || PartitionActor {
                    state: PartitionState::new(0),
                })
            });

            let dispatch_trade = |trade: TradeEvent| {
                let p = trade.partition % compute_shards;
                if let Some((ref part0_ref, _)) = part0 {
                    if p == 0 {
                        let _ = part0_ref.try_tell(PartitionMsg::Trade(trade));
                    } else {
                        let _ = ap_txs[p - 1].try_send(ShardCmd::Trade(trade));
                    }
                } else {
                    let _ = ap_txs[p].try_send(ShardCmd::Trade(trade));
                }
            };

            let mut generator = TradeGenerator::new(rng_seed, compute_shards);
            let mut coord = CoordinatorState::new(meta, compute_shards, compute_apic_ids);
            if recovery.frames_recovered > 0 {
                coord.restore_from_wal(
                    recovery.frames_recovered,
                    recovery.last_seq,
                    recovery.history,
                );
            }

            let nic_driver = net.driver_name();
            let mac = net.mac_address();
            let msix_on = net.msix_enabled();
            let tls_on = server.tls_enabled();
            let mut last_trade_ms = 0u64;
            let mut last_slide_ms = 0u64;
            let mut last_wdt_ms = 0u64;
            let mut banner_printed = false;

            // Pre-warm every universe symbol and every compute shard on boot.
            let seed_rounds = TICKER_UNIVERSE.len().max(compute_shards);
            for i in 0..seed_rounds {
                let mut t = generator.trade_for_universe_idx(i, BASE_EPOCH_MS);
                t.partition = i % compute_shards;
                coord.trades_generated += 1;
                dispatch_trade(t);
            }
            for _ in 0..48 {
                let t = generator.next_trade(BASE_EPOCH_MS);
                coord.trades_generated += 1;
                dispatch_trade(t);
            }
            yield_now().await;

            // Parallel fan-out / fan-in initial snapshot across all compute shards.
            let mut init_rxs = Vec::with_capacity(ap_txs.len());
            for tx in &ap_txs {
                let (rtx, rrx) = metal_oneshot();
                let _ = tx.try_send(ShardCmd::Snapshot(rtx));
                init_rxs.push(rrx);
            }
            let mut init_summaries = Vec::with_capacity(compute_shards);
            if let Some((ref part0_ref, _)) = part0
                && let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await
            {
                init_summaries.push(s0);
            }
            for rrx in init_rxs {
                if let Ok(summary) = rrx.await {
                    init_summaries.push(summary);
                }
            }

            let wal_msg = coord.publish_slide(&init_summaries, BASE_EPOCH_MS);
            if wal.append(coord.reports_published, BASE_EPOCH_MS, wal_msg.as_bytes()) {
                coord.wal_frames_persisted += 1;
            }
            let mut latest_snap_json = coord.to_snapshot_json();
            let mut latest_ws_json = coord.to_ws_event_json();
            let mut shutdown_at_ms: Option<u64> = None;
            #[cfg(feature = "qemu-exit")]
            let mut wx_fault_at_ms: Option<u64> = None;

            enum UdpReply {
                Pong,
                Health,
                Custom(String),
            }

            let udp_pong_bytes = format!(
                "PONG core=0 driver={nic_driver} io_mode={io_mode} tx_csum={tx_csum_on}\n"
            )
            .into_bytes();
            let mut udp_replies: Vec<(smoltcp::wire::IpEndpoint, UdpReply)> = Vec::with_capacity(64);
            let mut udp_health_buf = String::with_capacity(384);
            let mut leased_ip_str = String::from("pending");

            loop {
                // 1. Single-pass `smoltcp` ingress (piggybacks TCP ACKs onto HTTP
                //    responses during `flush_egress` below, cutting TX packets and
                //    KVM doorbell VM-exits in half) + DHCPv4 + SharedIpConfig.
                let rx_before = net.rx_packets();
                let polled = net.poll_ingress();
                let rx_delta = net.rx_packets().saturating_sub(rx_before);
                let uptime_ms = polled.uptime_ms;
                LAST_UPTIME_MS.store(uptime_ms, Ordering::Relaxed);
                let wall_ms = BASE_EPOCH_MS.saturating_add(uptime_ms);

                // Pet hardware watchdog every <= 1 second (well within 10s reset window).
                if let Some(ref mut wdt) = watchdog
                    && uptime_ms.saturating_sub(last_wdt_ms) >= 500
                {
                    last_wdt_ms = uptime_ms;
                    wdt.pet();
                }

                if let Some(change) = polled.ip_change {
                    match change {
                        IpChange::DhcpConfigured { cidr, router } => {
                            coord.meta.net_desc = format!(
                                "{nic_driver} ({}, {io_mode}, {net_queues}q, {msix_label}, tx_csum={tx_csum_on}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT} / mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                                cidr.address(),
                                mac[0],
                                mac[1],
                                mac[2],
                                mac[3],
                                mac[4],
                                mac[5]
                            );
                            leased_ip_str.clear();
                            let _ = write!(leased_ip_str, "{}", cidr.address());
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = MetalSerial::new();
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] DHCPv4 lease acquired: {cidr} (gw={router:?})"
                                );
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{leased_ip_str}:{LISTEN_PORT}/ https://{leased_ip_str}:{TLS_LISTEN_PORT}/ udp://{leased_ip_str}:{UDP_QUOTE_PORT} (cores={online_cores}, compute_shards={compute_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, driver={nic_driver}, msix={msix_on}, tls={tls_on}, wal={})",
                                    wal.label()
                                );
                            }
                        }
                        IpChange::StaticFallback { cidr, .. } => {
                            leased_ip_str.clear();
                            let _ = write!(leased_ip_str, "{}", cidr.address());
                            coord.meta.net_desc = format!(
                                "{nic_driver} ({leased_ip_str} static fallback, {io_mode}, {net_queues}q, tx_csum={tx_csum_on}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT})"
                            );
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = MetalSerial::new();
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{leased_ip_str}:{LISTEN_PORT}/ https://{leased_ip_str}:{TLS_LISTEN_PORT}/ udp://{leased_ip_str}:{UDP_QUOTE_PORT} (cores={online_cores}, compute_shards={compute_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, driver={nic_driver}, msix={msix_on}, tls={tls_on}, fallback)"
                                );
                            }
                        }
                        IpChange::DhcpDeconfigured => {
                            leased_ip_str.clear();
                            leased_ip_str.push_str("pending");
                        }
                    }
                }

                // 2a. Zero-copy, zero-allocation bare-metal UDP :9000 quote/ping fast path.
                udp_replies.clear();
                while let Some((ep, reply)) =
                    udp.try_recv_in_place(net.sockets_mut(), |payload, ep| {
                        let req = core::str::from_utf8(payload).unwrap_or("").trim();
                        let reply = if req.eq_ignore_ascii_case("PING") {
                            UdpReply::Pong
                        } else if req.eq_ignore_ascii_case("HEALTH") {
                            UdpReply::Health
                        } else if let Some(rep) = &coord.latest_report
                            && let Some(top1) = rep.top.first()
                        {
                            UdpReply::Custom(format!(
                                "QUOTE leader={} vol={} vwap_cents={} reports={} core=0\n",
                                top1.ticker, top1.volume, top1.vwap_cents, coord.reports_published
                            ))
                        } else {
                            UdpReply::Custom(format!(
                                "QUOTE pending reports={} core=0\n",
                                coord.reports_published
                            ))
                        };
                        (ep, reply)
                    })
                {
                    udp_replies.push((ep, reply));
                }
                let udp_rx_delta = udp_replies.len() as u64;
                let wdt_pets_now = watchdog.as_ref().map_or(0, |w| w.pet_count());
                for (ep, reply) in udp_replies.drain(..) {
                    match reply {
                        UdpReply::Pong => {
                            let _ = udp.try_send(net.sockets_mut(), ep, &udp_pong_bytes);
                        }
                        UdpReply::Health => {
                            let snap = LiveTelemetry {
                                ip: &leased_ip_str,
                                uptime_ms,
                                rx_packets: net.rx_packets(),
                                tx_packets: net.tx_packets(),
                                doorbell_rings: net.doorbell_rings(),
                                irq_count: net.irq_count(),
                                ipi_irqs: ipi_irq_count(),
                                tx_drops: net.tx_drops(),
                                udp_rx: udp.rx_datagrams(),
                                udp_tx: udp.tx_datagrams(),
                                wdt_pets: wdt_pets_now,
                                reports_published: coord.reports_published,
                                wal_frames_persisted: coord.wal_frames_persisted,
                                wal_frames_recovered: coord.wal_frames_recovered,
                                wal_last_write_us: wal.last_write_us,
                                wal_max_write_us: wal.max_write_us,
                                trades_total: coord.trades_generated + coord.trades_injected,
                            };
                            format_health_into(
                                &mut udp_health_buf,
                                &static_telemetry,
                                &snap,
                                server.tls_requests_served(),
                                server.timed_out_connections(),
                                server.ws_client_count(),
                            );
                            let _ =
                                udp.try_send(net.sockets_mut(), ep, udp_health_buf.as_bytes());
                        }
                        UdpReply::Custom(msg) => {
                            let _ = udp.try_send(net.sockets_mut(), ep, msg.as_bytes());
                        }
                    }
                }

                // 2b. Zero-alloc counter snapshot + HTTP/3 (QUIC v1 UDP :8443) +
                //     HTTP/HTTPS/WS keep-alive poll (`/health` and `/metrics` are
                //     lazily formatted only on request).
                let live_telemetry = LiveTelemetry {
                    ip: &leased_ip_str,
                    uptime_ms,
                    rx_packets: net.rx_packets(),
                    tx_packets: net.tx_packets(),
                    doorbell_rings: net.doorbell_rings(),
                    irq_count: net.irq_count(),
                    ipi_irqs: ipi_irq_count(),
                    tx_drops: net.tx_drops(),
                    udp_rx: udp.rx_datagrams(),
                    udp_tx: udp.tx_datagrams(),
                    wdt_pets: wdt_pets_now,
                    reports_published: coord.reports_published,
                    wal_frames_persisted: coord.wal_frames_persisted,
                    wal_frames_recovered: coord.wal_frames_recovered,
                    wal_last_write_us: wal.last_write_us,
                    wal_max_write_us: wal.max_write_us,
                    trades_total: coord.trades_generated + coord.trades_injected,
                };
                let now_us = now().as_nanos() / 1_000;
                let (h3_rx, h3_tx) = h3_server.poll(
                    net.sockets_mut(),
                    now_us,
                    &live_telemetry,
                    server.tls_requests_served(),
                    server.timed_out_connections(),
                    server.ws_client_count(),
                    &latest_snap_json,
                );
                let had_h3 = h3_rx > 0 || h3_tx > 0;
                // Only scan idle `TcpState::Listen` slots if non-UDP Ethernet frames arrived.
                let scan_listeners = rx_delta > udp_rx_delta + h3_rx as u64;
                let fx = server.poll(
                    net.sockets_mut(),
                    wall_ms,
                    scan_listeners,
                    compute_shards,
                    &latest_snap_json,
                    &latest_ws_json,
                    &live_telemetry,
                    &last_crash_json,
                    #[cfg(feature = "qemu-exit")]
                    &mut |pages, qd, use_fua| wal.bench_durable_wal(pages, qd, use_fua),
                );
                let had_injected_trades = !fx.injected_trades.is_empty();
                for trade in fx.injected_trades {
                    coord.trades_injected += 1;
                    dispatch_trade(trade);
                }
                if (fx.shutdown_requested || bsp_shared.shutdown_requested.load(Ordering::Acquire))
                    && shutdown_at_ms.is_none()
                {
                    shutdown_at_ms = Some(uptime_ms);
                }
                #[cfg(feature = "qemu-exit")]
                if fx.wx_fault_requested && wx_fault_at_ms.is_none() {
                    wx_fault_at_ms = Some(uptime_ms);
                }

                // 3. Emit synthetic trades every 100 ms across all compute shards.
                if uptime_ms.saturating_sub(last_trade_ms) >= 100 {
                    last_trade_ms = uptime_ms;
                    for _ in 0..8 {
                        let t = generator.next_trade(wall_ms);
                        coord.trades_generated += 1;
                        dispatch_trade(t);
                    }
                }

                // 4. Every 1s: parallel cross-core snapshot + pipelined WAL + WS/WSS broadcast.
                if uptime_ms.saturating_sub(last_slide_ms) >= SLIDE_MS {
                    last_slide_ms = uptime_ms;
                    let mut rxs = Vec::with_capacity(ap_txs.len());
                    for tx in &ap_txs {
                        let (rtx, rrx) = metal_oneshot();
                        let _ = tx.try_send(ShardCmd::Snapshot(rtx));
                        rxs.push(rrx);
                    }
                    let mut summaries = Vec::with_capacity(compute_shards);
                    if let Some((ref part0_ref, _)) = part0
                        && let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await
                    {
                        summaries.push(s0);
                    }
                    for rrx in rxs {
                        if let Ok(summary) = rrx.await {
                            summaries.push(summary);
                        }
                    }

                    let wal_summary = coord.publish_slide(&summaries, wall_ms);
                    if wal.append(coord.reports_published, wall_ms, wal_summary.as_bytes()) {
                        coord.wal_frames_persisted += 1;
                    }
                    latest_snap_json = coord.to_snapshot_json();
                    latest_ws_json = coord.to_ws_event_json();
                    server.broadcast_ws_text(&latest_ws_json);
                }

                // 5. Flush outbound replies immediately with coalesced TX doorbell
                //    (piggybacking TCP ACKs onto HTTP/TLS responses), handle
                //    shutdown/fault test, or park via adaptive NAPI + MSI-X.
                let (flush_ms, flush_changed) = net.flush_egress();
                #[cfg(feature = "qemu-exit")]
                if let Some(fault_ms) = wx_fault_at_ms
                    && flush_ms.saturating_sub(fault_ms) >= 30
                {
                    trigger_wx_rodata_fault();
                }
                if let Some(shut_ms) = shutdown_at_ms
                    && flush_ms.saturating_sub(shut_ms) >= 40
                {
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
                    if let Some(ref mut wdt) = watchdog {
                        wdt.disable(&ecam);
                    }
                    bsp_shared.stop_rss_workers.store(true, Ordering::Release);
                    for tx in &ap_txs {
                        let _ = tx.try_send(ShardCmd::Stop);
                    }
                    drop(ap_txs);
                    if let Some((part0_ref, part0_task)) = part0 {
                        let _ = part0_ref.tell(PartitionMsg::Stop).await;
                        let exit = part0_task.await;
                        debug_assert_eq!(exit, ExitReason::Normal);
                    }
                    break (
                        coord.reports_published,
                        net.tx_drops(),
                        net.irq_count(),
                        server.tls_requests_served(),
                        h3_server.requests_served(),
                        server.timed_out_connections(),
                        wdt_pets,
                        udp.rx_datagrams(),
                        net.rx_packets(),
                        net.tx_packets(),
                        net.doorbell_rings(),
                    );
                }

                if net.has_rx_pending()
                    || polled.socket_changed
                    || flush_changed
                    || had_h3
                    || had_injected_trades
                    || fx.has_pending_work
                    || polled.ip_change.is_some()
                {
                    yield_now().await;
                } else {
                    let next_trade_ms =
                        100u64.saturating_sub(flush_ms.saturating_sub(last_trade_ms));
                    let next_slide_ms =
                        SLIDE_MS.saturating_sub(flush_ms.saturating_sub(last_slide_ms));
                    let mut budget = Duration::from_millis(next_trade_ms.min(next_slide_ms));
                    let now_us = now().as_nanos() / 1_000;
                    if let Some(dl) = h3_server.next_timeout_us(now_us) {
                        budget = budget.min(Duration::from_micros(dl.saturating_sub(now_us)));
                    }
                    if shutdown_at_ms.is_some() {
                        budget = budget.min(Duration::from_millis(5));
                    }
                    #[cfg(feature = "qemu-exit")]
                    if wx_fault_at_ms.is_some() {
                        budget = budget.min(Duration::from_millis(5));
                    }
                    net.wait_for_activity(budget).await;
                }
            }
        },
    );

    let distinct_ap_shards = shared
        .ap_shard_ptrs
        .iter()
        .filter(|p| p.load(Ordering::Acquire) != 0)
        .count();

    let mut total_rx_pkts = final_rx_pkts;
    let mut total_tx_pkts = final_tx_pkts;
    let mut total_doorbells = final_doorbells;
    let mut total_msix_irqs = final_msix_irqs;
    let mut total_tx_drops = final_tx_drops;
    let mut total_tls_reqs = final_tls_reqs;
    let mut total_h3_reqs = final_h3_reqs;
    let mut total_udp_rx = final_udp_rx;
    let mut total_timeouts = final_timeouts;
    for st in &shared.rss_stats {
        total_rx_pkts = total_rx_pkts.saturating_add(st.rx_packets.load(Ordering::Acquire));
        total_tx_pkts = total_tx_pkts.saturating_add(st.tx_packets.load(Ordering::Acquire));
        total_doorbells = total_doorbells.saturating_add(st.doorbells.load(Ordering::Acquire));
        total_msix_irqs = total_msix_irqs.saturating_add(st.msix_irqs.load(Ordering::Acquire));
        total_tx_drops = total_tx_drops.saturating_add(st.tx_drops.load(Ordering::Acquire));
        total_tls_reqs = total_tls_reqs.saturating_add(st.tls_reqs.load(Ordering::Acquire));
        total_h3_reqs = total_h3_reqs.saturating_add(st.h3_reqs.load(Ordering::Acquire));
        total_udp_rx = total_udp_rx.saturating_add(st.udp_rx.load(Ordering::Acquire));
        total_timeouts = total_timeouts.saturating_add(st.timeouts.load(Ordering::Acquire));
    }

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = MetalSerial::new();
        if !shared.rss_stats.is_empty() {
            let mut per_q = format!("[{final_rx_pkts}");
            let mut per_q_drops = format!("[{final_tx_drops}");
            for st in &shared.rss_stats {
                let _ = write!(per_q, ",{}", st.rx_packets.load(Ordering::Acquire));
                let _ = write!(per_q_drops, ",{}", st.tx_drops.load(Ordering::Acquire));
            }
            per_q.push(']');
            per_q_drops.push(']');
            let _ = writeln!(
                s,
                "[metal-ticker] RSS per-queue rx_pkts={per_q} tx_drops={per_q_drops}"
            );
        }
        let _ = writeln!(
            s,
            "[metal-ticker] shutdown summary: cores={online_cores}, compute_shards={compute_shards}, ap_shards={distinct_ap_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, reports={final_reports}, tls_reqs={total_tls_reqs}, h3_reqs={total_h3_reqs}, udp_rx={total_udp_rx}, timeouts={total_timeouts}, wdt_pets={final_wdt_pets}, crash_recovered={crash_recovered_flag}, pkts={total_rx_pkts}/{total_tx_pkts}, doorbells={total_doorbells}, msix_irqs={total_msix_irqs}, ipi_irqs={}, tx_drops={total_tx_drops}",
            ipi_irq_count()
        );
        let _ = writeln!(s, "GLOMMIO_METAL_TICKER_SMOKE_PASS");
        // SAFETY: CPL 0 QEMU `isa-debug-exit`.
        unsafe { glommio_metal_runtime::boot::qemu_exit(0x10) }
    }

    #[cfg(not(feature = "qemu-exit"))]
    {
        let _ = (
            final_reports,
            total_tx_drops,
            total_msix_irqs,
            total_tls_reqs,
            total_h3_reqs,
            total_timeouts,
            final_wdt_pets,
            total_udp_rx,
            total_rx_pkts,
            total_tx_pkts,
            total_doorbells,
            distinct_ap_shards,
        );
        // SAFETY: CPL 0 permanent halt on clean exit.
        unsafe { glommio_metal_runtime::boot::halt_forever() }
    }
}
