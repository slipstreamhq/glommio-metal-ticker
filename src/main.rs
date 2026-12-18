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
//!   `MetalBlockDevice` + `MetalNetStack` DHCPv4 / MSI-X NAPI reactor)
//! - Layer 3: `ws-core` RFC 6455 WebSocket + `journal-core` CRC32C WAL +
//!   `actor-core` dynamic N-core `PartitionActor` shards serving
//!   `http://<leased-ip>:8080/`

#![no_std]
#![no_main]

extern crate alloc;

mod http_ws;
mod ticker;

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write as _,
    panic::PanicInfo,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use actor_core::{Actor, ActorContext, ExitReason, LocalReplyTo};
use glommio_metal_drivers::{
    EcamRegion, IpChange, MetalBlockDevice, MetalDevices, MetalNetStack, MsixRoute, NetStackConfig,
    ProbeConfig, collect_pci_mmio_ranges,
};
use glommio_metal_hal::{
    DirectMapFrameProvider,
    addr::DirectMapOffset,
    arch::x86_64::{COM1_PORT, Serial16550},
    frame_alloc::PhysFrameAllocator,
    tsc::TscCalibration,
    uefi_abi::{Handle, Status, SystemTable},
};
use glommio_metal_runtime::{
    MetalOneshotSender, MetalReceiver, MetalTakeCell,
    arch::x86_64_irq::ipi_irq_count,
    boot::{MetalBootConfig, MetalEarlyBoot, MetalHeapHooks, ShardContext},
    device_irq_vector, metal_oneshot, metal_unbounded_channel, spawn_local_actor, yield_now,
};
use glommio_metal_shardheap::{
    install as install_shardheap, install_clock as install_shardheap_clock, shardheap::ShardAlloc,
    with_frame_provider,
};
use journal_core::{DEFAULT_MAX_FRAME_BYTES, encode_event_frame, encode_segment_header};

use crate::{
    http_ws::{HttpWsServer, LISTEN_PORT},
    ticker::{
        CoordinatorState, PartitionState, PartitionSummary, RuntimeMetadata, SLIDE_MS,
        TICKER_UNIVERSE, TradeEvent, TradeGenerator,
    },
};

#[global_allocator]
static GLOBAL_ALLOC: ShardAlloc = ShardAlloc::new();

/// Device IRQ slot bound to the NIC's PCIe MSI-X RX vector (`0x40`).
const NET_IRQ_SLOT: u8 = 0;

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
    // SAFETY: CPL 0 QEMU execution with `isa-debug-exit`.
    unsafe {
        glommio_metal_runtime::boot::panic_to_com1_and_qemu_exit(info, "metal-ticker", 0x11)
    }
    #[cfg(not(feature = "qemu-exit"))]
    // SAFETY: CPL 0 x86_64 execution with COM1 accessible.
    unsafe {
        glommio_metal_runtime::boot::panic_to_com1_and_halt(info, "metal-ticker")
    }
}

/// Pure-safe `journal-core` CRC32C WAL appender over [`MetalBlockDevice`].
struct WalWriter {
    disk: Option<MetalBlockDevice>,
    next_page: u64,
}

impl WalWriter {
    fn new(disk: Option<MetalBlockDevice>) -> Self {
        Self { disk, next_page: 0 }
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
        let total_pages = dev.page_count();
        if total_pages == 0 {
            return false;
        }
        let mut frame = Vec::with_capacity(128);
        if seq == 1 {
            frame.extend_from_slice(&encode_segment_header());
        }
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
            self.next_page = 0; // wrap ring buffer on scratch WAL volume
        }
        if dev.write_page_and_flush(self.next_page, &frame).is_ok() {
            self.next_page += 1;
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
    ap_rxs: Vec<MetalTakeCell<MetalReceiver<ShardCmd>>>,
    ap_shard_ptrs: Vec<AtomicUsize>,
}

/// Async entry executed concurrently on every discovered AP core (`1..N`).
async fn ap_shard_main(ctx: ShardContext, shared: Arc<TickerShared>) {
    let shard_idx = ctx.shard_index();
    let ap_slot = shard_idx - 1;
    let (actor_ref, actor_task) =
        spawn_local_actor(shard_idx as u16, 1024, move || PartitionActor {
            state: PartitionState::new(shard_idx),
        });
    shared.ap_shard_ptrs[ap_slot].store(ctx.alloc_shard_ptr(), Ordering::Release);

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
                        .unwrap_or_else(|_| PartitionState::new(shard_idx).window_summary());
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
    // SAFETY: Valid UEFI firmware handoff on x86_64 BSP at CPL 0.
    let early = unsafe {
        MetalEarlyBoot::enter_uefi(
            image_handle,
            system_table,
            ShardHeapHooks,
            MetalBootConfig::default(),
        )
    };
    let mut serial = Serial16550::new(COM1_PORT);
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

    // 4. Auto-probe NIC (AWS ENA or VirtIO-Net with MSI-X), VirtIO-RNG, and scratch WAL
    //    storage (pipelined PCIe NVMe or VirtIO-Blk).
    let net_route = MsixRoute::new(
        kernel.bsp_apic_id(),
        device_irq_vector(NET_IRQ_SLOT).expect("valid IRQ slot"),
    );
    let probe_cfg = ProbeConfig::default()
        .with_net_msix(net_route)
        .with_nvme_queues(online_cores as u16)
        .with_initial_seed(kernel.boot_tsc());
    let devices = kernel.with_frame_provider(|pages| {
        // SAFETY: All PCIe BARs mapped UC MMIO by `harden_and_boot_smp`; IDT active for `net_route`.
        unsafe { MetalDevices::probe(&ecam, &pci_devices, kernel.direct_map(), pages, probe_cfg) }
    });

    let nic = devices
        .nic
        .expect("no supported NIC (AWS ENA or virtio-net) found on PCIe bus");
    let _ = writeln!(
        serial,
        "[metal-ticker] NIC={} (msix={}, placement={:?}, rng_hw={})",
        nic.driver_name(),
        nic.msix_enabled(),
        devices.ena_tx_placement,
        devices.rng_hardware_seeded
    );
    let mut wal = WalWriter::new(devices.block);
    let wal_label = wal.label();
    let _ = writeln!(serial, "[metal-ticker] WAL={wal_label}");

    let mut net = MetalNetStack::new(nic, NetStackConfig::new(devices.rng_entropy, NET_IRQ_SLOT));
    let mut server = HttpWsServer::new(net.sockets_mut());

    let msix_label = if net.msix_enabled() { "MSI-X" } else { "poll" };
    let meta = RuntimeMetadata {
        net_desc: format!(
            "{} ({msix_label}, zero-copy DMA, DHCP pending)",
            net.driver_name()
        ),
        storage_desc: wal_label,
        allocator_desc: format!(
            "shardheap ({} cores, {} MiB phys, W^X)",
            online_cores,
            kernel.free_bytes() / (1024 * 1024)
        ),
        target_desc: format!("x86_64-unknown-uefi (zero-Linux, {online_cores}vCPU SMP)"),
    };
    let shard_apic_ids = kernel.apic_ids().to_vec();
    let rng_seed = devices.rng_entropy;

    // 5. Wire cross-core `MetalChannel`s for Cores `1..online_cores` and launch the
    //    sharded `MetalExecutor` pool across all discovered CPU cores.
    let mut ap_txs = Vec::with_capacity(aps_online);
    let mut ap_rxs = Vec::with_capacity(aps_online);
    let mut ap_shard_ptrs = Vec::with_capacity(aps_online);
    for _ in 0..aps_online {
        let (tx, rx) = metal_unbounded_channel::<ShardCmd>();
        ap_txs.push(tx);
        ap_rxs.push(MetalTakeCell::new(rx));
        ap_shard_ptrs.push(AtomicUsize::new(0));
    }
    let shared = Arc::new(TickerShared {
        ap_rxs,
        ap_shard_ptrs,
    });

    let (final_reports, final_tx_drops, final_msix_irqs) = kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_shard_main,
        move |_ctx, _shared| async move {
            let (part0_ref, part0_task) = spawn_local_actor(0, 1024, || PartitionActor {
                state: PartitionState::new(0),
            });

            let dispatch_trade = |trade: TradeEvent| {
                let p = trade.partition % online_cores;
                if p == 0 {
                    let _ = part0_ref.try_tell(PartitionMsg::Trade(trade));
                } else {
                    let _ = ap_txs[p - 1].try_send(ShardCmd::Trade(trade));
                }
            };

            let mut generator = TradeGenerator::new(rng_seed, online_cores);
            let mut coord = CoordinatorState::new(meta, online_cores, shard_apic_ids);
            let nic_driver = net.driver_name();
            let mac = net.mac_address();
            let msix_on = net.msix_enabled();
            let base_epoch_ms: u64 = 1_766_000_000_000;
            let mut last_trade_ms = 0u64;
            let mut last_slide_ms = 0u64;
            let mut banner_printed = false;
            let mut health_line =
                format!("ok driver={nic_driver} cores={online_cores} ip=pending\n");

            // Pre-warm every universe symbol and every online core shard on boot.
            let seed_rounds = TICKER_UNIVERSE.len().max(online_cores);
            for i in 0..seed_rounds {
                let mut t = generator.trade_for_universe_idx(i, base_epoch_ms);
                t.partition = i % online_cores;
                coord.trades_generated += 1;
                dispatch_trade(t);
            }
            for _ in 0..48 {
                let t = generator.next_trade(base_epoch_ms);
                coord.trades_generated += 1;
                dispatch_trade(t);
            }
            yield_now().await;

            // Parallel fan-out / fan-in initial snapshot across all online cores.
            let mut init_rxs = Vec::with_capacity(ap_txs.len());
            for tx in &ap_txs {
                let (rtx, rrx) = metal_oneshot();
                let _ = tx.try_send(ShardCmd::Snapshot(rtx));
                init_rxs.push(rrx);
            }
            let mut init_summaries = Vec::with_capacity(online_cores);
            if let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await {
                init_summaries.push(s0);
            }
            for rrx in init_rxs {
                if let Ok(summary) = rrx.await {
                    init_summaries.push(summary);
                }
            }

            let wal_msg = coord.publish_slide(&init_summaries, base_epoch_ms);
            if wal.append(coord.reports_published, base_epoch_ms, wal_msg.as_bytes()) {
                coord.wal_frames_persisted += 1;
            }
            let mut latest_snap_json = coord.to_snapshot_json();
            let mut latest_ws_json = coord.to_ws_event_json();
            let mut shutdown_at_ms: Option<u64> = None;

            loop {
                // 1. Advance `smoltcp` + DHCPv4 + optional static fallback.
                let polled = net.poll();
                let uptime_ms = polled.uptime_ms;
                let wall_ms = base_epoch_ms.saturating_add(uptime_ms);

                if let Some(change) = polled.ip_change {
                    match change {
                        IpChange::DhcpConfigured { cidr, router } => {
                            coord.meta.net_desc = format!(
                                "{nic_driver} ({}, {msix_label}, zero-copy / mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                                cidr.address(),
                                mac[0],
                                mac[1],
                                mac[2],
                                mac[3],
                                mac[4],
                                mac[5]
                            );
                            health_line = format!(
                                "ok driver={nic_driver} cores={online_cores} ip={} port={LISTEN_PORT} reports={} wal={} msix={msix_on} msix_irqs={} ipi_irqs={}\n",
                                cidr.address(),
                                coord.reports_published,
                                coord.wal_frames_persisted,
                                net.irq_count(),
                                ipi_irq_count()
                            );
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = Serial16550::new(COM1_PORT);
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] DHCPv4 lease acquired: {cidr} (gw={router:?})"
                                );
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{}:{LISTEN_PORT}/ (cores={online_cores}, driver={nic_driver}, msix={msix_on}, wal={})",
                                    cidr.address(),
                                    wal.label()
                                );
                            }
                        }
                        IpChange::StaticFallback { cidr, .. } => {
                            coord.meta.net_desc =
                                format!("{nic_driver} ({} static fallback)", cidr.address());
                            health_line = format!(
                                "ok driver={nic_driver} cores={online_cores} ip={} port={LISTEN_PORT} reports={} wal={} msix={msix_on} msix_irqs={} ipi_irqs={}\n",
                                cidr.address(),
                                coord.reports_published,
                                coord.wal_frames_persisted,
                                net.irq_count(),
                                ipi_irq_count()
                            );
                            if !banner_printed {
                                banner_printed = true;
                                let mut s = Serial16550::new(COM1_PORT);
                                let _ = writeln!(
                                    s,
                                    "[metal-ticker] READY http://{}:{LISTEN_PORT}/ (cores={online_cores}, driver={nic_driver}, msix={msix_on}, fallback)",
                                    cidr.address()
                                );
                            }
                        }
                        IpChange::DhcpDeconfigured => {}
                    }
                }

                // 2. Serve HTTP/1.1 + RFC 6455 WebSocket connections.
                let fx = server.poll(
                    net.sockets_mut(),
                    wall_ms,
                    online_cores,
                    &latest_snap_json,
                    &latest_ws_json,
                    &health_line,
                );
                let had_injected_trades = !fx.injected_trades.is_empty();
                for trade in fx.injected_trades {
                    coord.trades_injected += 1;
                    dispatch_trade(trade);
                }
                if fx.shutdown_requested && shutdown_at_ms.is_none() {
                    shutdown_at_ms = Some(uptime_ms);
                }

                // 3. Emit synthetic trades every 100 ms across all `online_cores`.
                if uptime_ms.saturating_sub(last_trade_ms) >= 100 {
                    last_trade_ms = uptime_ms;
                    for _ in 0..8 {
                        let t = generator.next_trade(wall_ms);
                        coord.trades_generated += 1;
                        dispatch_trade(t);
                    }
                }

                // 4. Every 1s: parallel cross-core snapshot + pipelined WAL + WS broadcast.
                if uptime_ms.saturating_sub(last_slide_ms) >= SLIDE_MS {
                    last_slide_ms = uptime_ms;
                    let mut rxs = Vec::with_capacity(ap_txs.len());
                    for tx in &ap_txs {
                        let (rtx, rrx) = metal_oneshot();
                        let _ = tx.try_send(ShardCmd::Snapshot(rtx));
                        rxs.push(rrx);
                    }
                    let mut summaries = Vec::with_capacity(online_cores);
                    if let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await {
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
                    let ip_str = net
                        .leased_ip()
                        .map(|c| format!("{}", c.address()))
                        .unwrap_or_else(|| String::from("pending"));
                    health_line = format!(
                        "ok driver={nic_driver} cores={online_cores} ip={ip_str} port={LISTEN_PORT} reports={} wal={} ws={} msix={msix_on} msix_irqs={} ipi_irqs={}\n",
                        coord.reports_published,
                        coord.wal_frames_persisted,
                        server.ws_client_count(),
                        net.irq_count(),
                        ipi_irq_count()
                    );
                    server.broadcast_ws_text(&latest_ws_json);
                }

                // 5. Flush outbound replies immediately, handle clean shutdown, or park on MSI-X.
                let (flush_ms, flush_changed) = net.flush();
                if let Some(shut_ms) = shutdown_at_ms
                    && flush_ms.saturating_sub(shut_ms) >= 40
                {
                    for tx in &ap_txs {
                        let _ = tx.try_send(ShardCmd::Stop);
                    }
                    drop(ap_txs);
                    let _ = part0_ref.tell(PartitionMsg::Stop).await;
                    let exit = part0_task.await;
                    debug_assert_eq!(exit, ExitReason::Normal);
                    break (coord.reports_published, net.tx_drops(), net.irq_count());
                }

                if polled.socket_changed || flush_changed || had_injected_trades {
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
        let mut s = Serial16550::new(COM1_PORT);
        let _ = writeln!(
            s,
            "[metal-ticker] shutdown summary: cores={online_cores}, ap_shards={distinct_ap_shards}, reports={final_reports}, msix_irqs={final_msix_irqs}, ipi_irqs={}, tx_drops={final_tx_drops}",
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
            distinct_ap_shards,
        );
        // SAFETY: CPL 0 permanent halt on clean exit.
        unsafe { glommio_metal_runtime::boot::halt_forever() }
    }
}
