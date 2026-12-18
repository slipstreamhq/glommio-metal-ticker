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
    ConnTimeoutConfig, CrashDumpRecord, EcamRegion, IoTopologyPolicy, IpChange, MetalBlockDevice,
    MetalDevices, MetalNetPool, MetalNetStack, MetalNetWorkerSpec, MetalTimeProvider,
    MetalUdpSocket, NetStackConfig, NvmeCrashSink, ProbeConfig, build_tls13_server_config,
    collect_pci_mmio_ranges, generate_self_signed_ed25519, read_crash_sector, seed_metal_rng,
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
    http_ws::{HttpWsServer, LISTEN_PORT, TLS_LISTEN_PORT},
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

struct TickerShared {
    dedicated_io_core: bool,
    io_mode: &'static str,
    stop_rss_workers: AtomicBool,
    ap_rxs: Vec<MetalTakeCell<MetalReceiver<ShardCmd>>>,
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_shard_ptrs: Vec<AtomicUsize>,
}

/// Per-core secondary RSS network task running lock-free on AP cores `1..Q`
/// whenever multi-queue RSS hardware (`mq-per-core` / `poll-mode`) is active.
async fn rss_net_worker_task(
    shard_idx: usize,
    spec: MetalNetWorkerSpec,
    shared: Arc<TickerShared>,
) {
    let mut stack = spec.into_stack();
    let driver = stack.driver_name();
    let queue_index = stack.queue_index();
    let tx_csum = stack.tx_csum_offload();
    let io_mode = shared.io_mode;
    let mut udp = MetalUdpSocket::bind(stack.sockets_mut(), UDP_QUOTE_PORT, 32, 32)
        .expect("bind AP RSS UDP :9000");

    while !shared.stop_rss_workers.load(Ordering::Acquire) {
        let polled = stack.poll();
        let rx_pkts = stack.rx_packets();
        let mut replies: Vec<(smoltcp::wire::IpEndpoint, String)> = Vec::new();
        while let Some((ep, resp)) = udp.try_recv_in_place(stack.sockets_mut(), |data, ep| {
            let cmd = core::str::from_utf8(data).unwrap_or("").trim();
            let reply = if cmd.eq_ignore_ascii_case("PING") {
                format!(
                    "PONG core={shard_idx} driver={driver} io_mode={io_mode} tx_csum={tx_csum}\n"
                )
            } else {
                format!("OK core={shard_idx} queue={queue_index} rx={rx_pkts}\n")
            };
            (ep, reply)
        }) {
            replies.push((ep, resp));
        }
        let had_udp = !replies.is_empty();
        for (ep, reply) in replies {
            let _ = udp.try_send(stack.sockets_mut(), ep, reply.as_bytes());
        }
        let (_, flush_changed) = stack.flush();
        if polled.socket_changed || flush_changed || had_udp {
            yield_now().await;
        } else {
            stack.wait_for_activity(Duration::from_millis(20)).await;
        }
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

    let rss_task = shared
        .ap_net_workers
        .get(ap_slot)
        .and_then(|cell| cell.take())
        .map(|spec| spawn_local(rss_net_worker_task(shard_idx, spec, Arc::clone(&shared))));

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

    // Seed pure-Rust TLS 1.3 CSPRNG from VirtIO-RNG + RDTSC + MAC, then mint an
    // ephemeral Ed25519 X.509 v3 server certificate for HTTPS/WSS on `:8443`.
    let mut seed_buf = [0u8; 24];
    seed_buf[0..8].copy_from_slice(&devices.rng_entropy.to_le_bytes());
    seed_buf[8..16].copy_from_slice(&kernel.boot_tsc().to_le_bytes());
    seed_buf[16..22].copy_from_slice(&nic.mac_address());
    seed_metal_rng(&seed_buf);
    let (cert_der, key_der) = generate_self_signed_ed25519(
        "glommio-metal-ticker.local",
        &[[127, 0, 0, 1], [10, 0, 2, 15]],
    );
    let tls_cfg = build_tls13_server_config(
        vec![cert_der],
        key_der,
        Arc::new(MetalTimeProvider::new(tls_now_unix_secs)),
    )
    .expect("build pure-Rust no_std TLS 1.3 ServerConfig");
    let _ = writeln!(
        serial,
        "[metal-ticker] TLS 1.3 ready on :{TLS_LISTEN_PORT} (pure-Rust Ed25519 + X25519 + ChaCha20/AES-GCM)"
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
    let mut udp = MetalUdpSocket::bind(net.sockets_mut(), UDP_QUOTE_PORT, 32, 32)
        .expect("bind zero-copy UDP :9000");
    let mut server = HttpWsServer::new(net.sockets_mut(), Some(tls_cfg), timeouts);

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
    let shared = Arc::new(TickerShared {
        dedicated_io_core,
        io_mode,
        stop_rss_workers: AtomicBool::new(false),
        ap_rxs,
        ap_net_workers,
        ap_shard_ptrs,
    });

    let free_ram_bytes = kernel.free_bytes();
    let (
        final_reports,
        final_tx_drops,
        final_msix_irqs,
        final_tls_reqs,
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

            let format_health = |ip: &str,
                                 coord: &CoordinatorState,
                                 server: &HttpWsServer,
                                 net: &MetalNetStack<'_>,
                                 udp: &MetalUdpSocket,
                                 wdt_pets: u64|
             -> String {
                format!(
                    "ok driver={nic_driver} io_mode={io_mode} net_q={net_queues} tx_csum={tx_csum_on} cores={online_cores} compute_shards={compute_shards} ip={ip} port={LISTEN_PORT} tls_port={TLS_LISTEN_PORT} udp_port={UDP_QUOTE_PORT} tls={tls_on} tls_reqs={} udp_rx={} timeouts={} reports={} wal={} wal_recovered={} crash_recovered={crash_recovered_flag} wdt_pets={wdt_pets} ws={} msix={msix_on} msix_irqs={} ipi_irqs={}\n",
                    server.tls_requests_served(),
                    udp.rx_datagrams(),
                    server.timed_out_connections(),
                    coord.reports_published,
                    coord.wal_frames_persisted,
                    coord.wal_frames_recovered,
                    server.ws_client_count(),
                    net.irq_count(),
                    ipi_irq_count()
                )
            };

            let format_metrics = |uptime_ms: u64,
                                  coord: &CoordinatorState,
                                  server: &HttpWsServer,
                                  net: &MetalNetStack<'_>,
                                  udp: &MetalUdpSocket,
                                  wal: &WalStore,
                                  wdt_pets: u64|
             -> String {
                format!(
                    "# HELP metal_uptime_seconds Unikernel uptime in seconds.\n\
                     # TYPE metal_uptime_seconds gauge\n\
                     metal_uptime_seconds {}.{:03}\n\
                     # HELP metal_cores_online Online SMP CPU cores.\n\
                     # TYPE metal_cores_online gauge\n\
                     metal_cores_online {online_cores}\n\
                     # HELP metal_compute_shards Active compute partition shards.\n\
                     # TYPE metal_compute_shards gauge\n\
                     metal_compute_shards {compute_shards}\n\
                     # HELP metal_net_queues Active hardware NIC RX/TX queue pairs.\n\
                     # TYPE metal_net_queues gauge\n\
                     metal_net_queues {net_queues}\n\
                     # HELP metal_rss_net_workers Active secondary per-core RSS network workers.\n\
                     # TYPE metal_rss_net_workers gauge\n\
                     metal_rss_net_workers {rss_workers_count}\n\
                     # HELP metal_net_tx_csum_offload Whether NIC hardware TX L4 checksum offload is enabled.\n\
                     # TYPE metal_net_tx_csum_offload gauge\n\
                     metal_net_tx_csum_offload {}\n\
                     # HELP metal_phys_ram_bytes Free physical RAM discovered at boot.\n\
                     # TYPE metal_phys_ram_bytes gauge\n\
                     metal_phys_ram_bytes {free_ram_bytes}\n\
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
                     metal_http_requests_total {}\n\
                     # HELP metal_tls_requests_total Total TLS 1.3 HTTPS/WSS requests served.\n\
                     # TYPE metal_tls_requests_total counter\n\
                     metal_tls_requests_total {}\n\
                     # HELP metal_conn_timeouts_total Total idle/Slowloris connections evicted.\n\
                     # TYPE metal_conn_timeouts_total counter\n\
                     metal_conn_timeouts_total {}\n\
                     # HELP metal_ws_clients Active upgraded WebSocket clients.\n\
                     # TYPE metal_ws_clients gauge\n\
                     metal_ws_clients {}\n\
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
                     metal_watchdog_pets_total {wdt_pets}\n\
                     # HELP metal_crash_recovered Whether a prior CRC32C crash dump was recovered on boot.\n\
                     # TYPE metal_crash_recovered gauge\n\
                     metal_crash_recovered {crash_recovered_flag}\n\
                     # HELP metal_trades_total Total synthetic + externally injected trades processed.\n\
                     # TYPE metal_trades_total counter\n\
                     metal_trades_total {}\n\
                     # HELP metal_reports_published_total Total Top-10 slide reports emitted.\n\
                     # TYPE metal_reports_published_total counter\n\
                     metal_reports_published_total {}\n",
                    uptime_ms / 1000,
                    uptime_ms % 1000,
                    u64::from(tx_csum_on),
                    net.rx_packets(),
                    net.tx_packets(),
                    net.doorbell_rings(),
                    udp.rx_datagrams(),
                    udp.tx_datagrams(),
                    net.irq_count(),
                    ipi_irq_count(),
                    net.tx_drops(),
                    server.total_requests_served(),
                    server.tls_requests_served(),
                    server.timed_out_connections(),
                    server.ws_client_count(),
                    coord.wal_frames_persisted,
                    coord.wal_frames_recovered,
                    wal.last_write_us,
                    wal.max_write_us,
                    coord.trades_generated + coord.trades_injected,
                    coord.reports_published,
                )
            };

            let wdt_pets_now = watchdog.as_ref().map_or(0, |w| w.pet_count());
            let mut health_line = format_health("pending", &coord, &server, &net, &udp, wdt_pets_now);
            let mut metrics_text =
                format_metrics(0, &coord, &server, &net, &udp, &wal, wdt_pets_now);

            loop {
                // 1. Advance `smoltcp` (SPDK batched RX/TX doorbells) + DHCPv4 + SharedIpConfig.
                let polled = net.poll();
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
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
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
                            let ip_s = format!("{}", cidr.address());
                            health_line =
                                format_health(&ip_s, &coord, &server, &net, &udp, wdt_pets);
                            metrics_text = format_metrics(
                                uptime_ms, &coord, &server, &net, &udp, &wal, wdt_pets,
                            );
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = MetalSerial::new();
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] DHCPv4 lease acquired: {cidr} (gw={router:?})"
                                );
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{ip_s}:{LISTEN_PORT}/ https://{ip_s}:{TLS_LISTEN_PORT}/ udp://{ip_s}:{UDP_QUOTE_PORT} (cores={online_cores}, compute_shards={compute_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, driver={nic_driver}, msix={msix_on}, tls={tls_on}, wal={})",
                                    wal.label()
                                );
                            }
                        }
                        IpChange::StaticFallback { cidr, .. } => {
                            let ip_s = format!("{}", cidr.address());
                            coord.meta.net_desc = format!(
                                "{nic_driver} ({ip_s} static fallback, {io_mode}, {net_queues}q, tx_csum={tx_csum_on}, TLS 1.3 :{TLS_LISTEN_PORT}, UDP :{UDP_QUOTE_PORT})"
                            );
                            health_line =
                                format_health(&ip_s, &coord, &server, &net, &udp, wdt_pets);
                            metrics_text = format_metrics(
                                uptime_ms, &coord, &server, &net, &udp, &wal, wdt_pets,
                            );
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = MetalSerial::new();
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{ip_s}:{LISTEN_PORT}/ https://{ip_s}:{TLS_LISTEN_PORT}/ udp://{ip_s}:{UDP_QUOTE_PORT} (cores={online_cores}, compute_shards={compute_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, driver={nic_driver}, msix={msix_on}, tls={tls_on}, fallback)"
                                );
                            }
                        }
                        IpChange::DhcpDeconfigured => {}
                    }
                }

                // 2a. Zero-copy bare-metal UDP :9000 quote/ping fast path.
                let mut udp_replies: Vec<(smoltcp::wire::IpEndpoint, String)> = Vec::new();
                while let Some((ep, reply)) =
                    udp.try_recv_in_place(net.sockets_mut(), |payload, ep| {
                        let req = core::str::from_utf8(payload).unwrap_or("").trim();
                        let reply = if req.eq_ignore_ascii_case("PING") {
                            format!(
                                "PONG core=0 driver={nic_driver} io_mode={io_mode} tx_csum={tx_csum_on}\n"
                            )
                        } else if req.eq_ignore_ascii_case("HEALTH") {
                            health_line.clone()
                        } else if let Some(rep) = &coord.latest_report
                            && let Some(top1) = rep.top.first()
                        {
                            format!(
                                "QUOTE leader={} vol={} vwap_cents={} reports={} core=0\n",
                                top1.ticker, top1.volume, top1.vwap_cents, coord.reports_published
                            )
                        } else {
                            format!("QUOTE pending reports={} core=0\n", coord.reports_published)
                        };
                        (ep, reply)
                    })
                {
                    udp_replies.push((ep, reply));
                }
                let had_udp = !udp_replies.is_empty();
                for (ep, reply) in udp_replies {
                    let _ = udp.try_send(net.sockets_mut(), ep, reply.as_bytes());
                }

                // 2b. Refresh dynamic health/metrics telemetry and poll HTTP/HTTPS/WS.
                let ip_str = net
                    .leased_ip()
                    .map(|c| format!("{}", c.address()))
                    .unwrap_or_else(|| String::from("pending"));
                if had_udp {
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
                    health_line = format_health(&ip_str, &coord, &server, &net, &udp, wdt_pets);
                    metrics_text =
                        format_metrics(uptime_ms, &coord, &server, &net, &udp, &wal, wdt_pets);
                }
                let prev_timeouts = server.timed_out_connections();
                let prev_tls_reqs = server.tls_requests_served();
                let prev_total_reqs = server.total_requests_served();
                let fx = server.poll(
                    net.sockets_mut(),
                    wall_ms,
                    compute_shards,
                    &latest_snap_json,
                    &latest_ws_json,
                    &health_line,
                    &metrics_text,
                    &last_crash_json,
                );
                if server.timed_out_connections() != prev_timeouts
                    || server.tls_requests_served() != prev_tls_reqs
                    || server.total_requests_served() != prev_total_reqs
                {
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
                    health_line = format_health(&ip_str, &coord, &server, &net, &udp, wdt_pets);
                    metrics_text =
                        format_metrics(uptime_ms, &coord, &server, &net, &udp, &wal, wdt_pets);
                }
                let had_injected_trades = !fx.injected_trades.is_empty();
                for trade in fx.injected_trades {
                    coord.trades_injected += 1;
                    dispatch_trade(trade);
                }
                if fx.shutdown_requested && shutdown_at_ms.is_none() {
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
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
                    health_line = format_health(&ip_str, &coord, &server, &net, &udp, wdt_pets);
                    metrics_text =
                        format_metrics(uptime_ms, &coord, &server, &net, &udp, &wal, wdt_pets);
                    server.broadcast_ws_text(&latest_ws_json);
                }

                // 5. Flush outbound replies immediately, handle clean shutdown/fault test, or park on MSI-X.
                let (flush_ms, flush_changed) = net.flush();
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
                        server.timed_out_connections(),
                        wdt_pets,
                        udp.rx_datagrams(),
                        net.rx_packets(),
                        net.tx_packets(),
                        net.doorbell_rings(),
                    );
                }

                if polled.socket_changed || flush_changed || had_injected_trades || had_udp {
                    yield_now().await;
                } else {
                    let next_trade_ms =
                        100u64.saturating_sub(flush_ms.saturating_sub(last_trade_ms));
                    let next_slide_ms =
                        SLIDE_MS.saturating_sub(flush_ms.saturating_sub(last_slide_ms));
                    let mut budget = Duration::from_millis(next_trade_ms.min(next_slide_ms));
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

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[metal-ticker] shutdown summary: cores={online_cores}, compute_shards={compute_shards}, ap_shards={distinct_ap_shards}, io_mode={io_mode}, net_q={net_queues}, tx_csum={tx_csum_on}, reports={final_reports}, tls_reqs={final_tls_reqs}, udp_rx={final_udp_rx}, timeouts={final_timeouts}, wdt_pets={final_wdt_pets}, crash_recovered={crash_recovered_flag}, pkts={}/{}, doorbells={final_doorbells}, msix_irqs={final_msix_irqs}, ipi_irqs={}, tx_drops={final_tx_drops}",
            final_rx_pkts,
            final_tx_pkts,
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
            final_tx_drops,
            final_msix_irqs,
            final_tls_reqs,
            final_timeouts,
            final_wdt_pets,
            final_udp_rx,
            final_rx_pkts,
            final_tx_pkts,
            final_doorbells,
            distinct_ap_shards,
        );
        // SAFETY: CPL 0 permanent halt on clean exit.
        unsafe { glommio_metal_runtime::boot::halt_forever() }
    }
}
