//! Bare-metal pure-Rust UEFI unikernel Top-10 stock ticker (`glommio-metal-ticker`).
//!
//! Boots directly from UEFI firmware (QEMU/KVM OVMF or AWS EC2 Nitro UEFI AMI)
//! with zero Linux kernel:
//! - Layer 0: `glommio-metal-hal` + `glommio-metal-shardheap` (`#[global_allocator]`)
//! - Layer 1: `glommio-metal-runtime` (`MetalExecutor` + IDT + Local APIC `STI; HLT`)
//! - Layer 2: `glommio-metal-drivers` PCIe ECAM + auto-detected AWS `EnaDevice` or
//!   `VirtioNet`, plus optional PCIe `NvmeController` or `VirtioBlk` WAL storage
//! - Layer 3: `smoltcp` DHCPv4 + TCP/IP stack + `ws-core` RFC 6455 WebSocket +
//!   `journal-core` CRC32C WAL persistence
//! - Layer 4: 4 partitioned `actor-core` worker actors feeding a live Top-10
//!   stock ticker dashboard at `http://<leased-ip>:8080/`

#![no_std]
#![no_main]

extern crate alloc;

mod http_ws;
mod ticker;

use alloc::{format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{fmt::Write as _, panic::PanicInfo, ptr, slice, time::Duration};

use actor_core::{
    Actor, ActorConfig, ActorContext, ActorIdGenerator, LocalRef, LocalReplyTo, MailboxConfig,
    NoCatchBoundary, NodeId, PollBoundary, RunnerHooks, RuntimeHandle, ShardId, local_mailbox,
    run_actor_with_handles,
};
use glommio_metal_drivers::{
    EcamRegion, EnaDevice, MetalNetSmoltcp, MsixRoute, NvmeController, NvmeIoQueue, VirtioBlk,
    VirtioNet, VirtioRng,
};
use glommio_metal_hal::{
    acpi::{parse_madt, parse_mcfg, parse_root_sdt_entries, parse_rsdp, parse_sdt_header},
    addr::{DirectMapOffset, PhysAddr},
    arch::x86_64::{
        COM1_PORT, Serial16550, cpuid_initial_apic_id, disable_interrupts, rdtsc,
        read_per_cpu_self_ptr, write_gs_base,
    },
    frame_alloc::PhysFrameAllocator,
    per_cpu::PerCpuBlock,
    uefi_abi::{Handle, Status, SystemTable, parse_uefi_memory_map},
};
use glommio_metal_runtime::{
    MetalActorRuntime, MetalClock, MetalExecutor, MetalExecutorConfig,
    arch::x86_64_irq::{ApicHltIdle, calibrate_tsc, init_local_apic_timer, install_idt},
    device_irq_count, device_irq_vector, now, sleep, spawn_local, timeout, wait_for_device_irq,
    yield_now,
};
use glommio_metal_shardheap::{
    install as install_shardheap, install_clock as install_shardheap_clock, shardheap::ShardAlloc,
    with_frame_provider,
};
use journal_core::{DEFAULT_MAX_FRAME_BYTES, encode_event_frame, encode_segment_header};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, PollResult, SocketSet},
    socket::dhcpv4::{self, Event as DhcpEvent},
    time::Instant as SmolInstant,
    wire::{EthernetAddress, IpCidr, Ipv4Address, Ipv4Cidr},
};

use crate::{
    http_ws::{HttpWsServer, LISTEN_PORT},
    ticker::{
        CoordinatorState, NUM_PARTITIONS, PartitionState, PartitionSummary, RuntimeMetadata,
        SLIDE_MS, TradeEvent, TradeGenerator,
    },
};

#[global_allocator]
static GLOBAL_ALLOC: ShardAlloc = ShardAlloc::new();

/// Expected size of optional 4 MiB scratch WAL disk attached in local QEMU tests.
const SCRATCH_WAL_SECTORS: u64 = 8192;

static mut UEFI_MMAP_BUF: [u8; 32 * 1024] = [0u8; 32 * 1024];
static mut FRAME_BITMAP: [u64; 2048] = [0u64; 2048];
static BSP_PER_CPU: PerCpuBlock = PerCpuBlock::new(0, 0, 0);

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    let mut serial = Serial16550::new(COM1_PORT);
    // SAFETY: CPL 0 after UEFI handoff with COM1 initialized.
    unsafe {
        disable_interrupts();
        let _ = writeln!(serial, "[metal-ticker] PANIC: {info}");
        #[cfg(feature = "qemu-exit")]
        glommio_metal_hal::arch::x86_64::qemu_debug_exit(0x11);
    }
    #[cfg(not(feature = "qemu-exit"))]
    loop {
        core::hint::spin_loop();
    }
}

unsafe fn read_phys_slice<'a>(phys: PhysAddr, len: usize) -> &'a [u8] {
    let p = ptr::with_exposed_provenance::<u8>(phys.as_u64() as usize);
    // SAFETY: Caller guarantees `phys..phys+len` is valid identity-mapped memory.
    unsafe { slice::from_raw_parts(p, len) }
}

unsafe fn read_acpi_table<'a>(phys: PhysAddr) -> &'a [u8] {
    // SAFETY: Every ACPI SDT starts with a 36-byte header containing its total length.
    let hdr_bytes = unsafe { read_phys_slice(phys, 36) };
    let total_len =
        u32::from_le_bytes([hdr_bytes[4], hdr_bytes[5], hdr_bytes[6], hdr_bytes[7]]) as usize;
    // SAFETY: ACPI firmware guarantees the table spans `total_len` bytes.
    unsafe { read_phys_slice(phys, total_len) }
}

/// Optional persistent WAL sink backed by PCIe NVMe or VirtIO block storage.
enum WalDisk {
    Nvme {
        queue: NvmeIoQueue,
        next_lba: u64,
        max_lbas: u64,
        lba_size: usize,
        label: String,
    },
    Virtio {
        blk: VirtioBlk,
        next_sector: u64,
        max_sectors: u64,
    },
    None,
}

impl WalDisk {
    fn label(&self) -> String {
        match self {
            Self::Nvme { label, .. } => label.clone(),
            Self::Virtio { max_sectors, .. } => {
                format!("virtio-blk ({} MiB WAL)", max_sectors / 2048)
            }
            Self::None => String::from("in-memory (no scratch WAL disk)"),
        }
    }

    fn append_wal_frame(&mut self, seq: u64, ts_ms: u64, payload: &[u8]) -> bool {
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
        let mut page = [0u8; 4096];
        let copy_len = frame.len().min(page.len());
        page[..copy_len].copy_from_slice(&frame[..copy_len]);

        match self {
            Self::Nvme {
                queue,
                next_lba,
                max_lbas,
                lba_size,
                ..
            } => {
                let lbas_per_page = (4096 / *lba_size).max(1) as u64;
                if *next_lba + lbas_per_page > *max_lbas {
                    *next_lba = 0; // wrap ring buffer on scratch WAL volume
                }
                if queue.write_blocks(*next_lba, &page).is_ok() {
                    let _ = queue.flush();
                    *next_lba += lbas_per_page;
                    return true;
                }
                false
            }
            Self::Virtio {
                blk,
                next_sector,
                max_sectors,
            } => {
                if *next_sector + 8 > *max_sectors {
                    *next_sector = 0;
                }
                if blk.write_sectors(*next_sector, &page).is_ok() {
                    let _ = blk.flush();
                    *next_sector += 8;
                    return true;
                }
                false
            }
            Self::None => false,
        }
    }
}

/// Messages processed by each of the 4 `PartitionActor`s.
enum PartitionMsg {
    Trade(TradeEvent),
    Snapshot(LocalReplyTo<PartitionSummary>),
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
        _ctx: &mut ActorContext<Self>,
    ) -> Result<(), Self::Error> {
        match msg {
            PartitionMsg::Trade(t) => self.state.ingest(&t),
            PartitionMsg::Snapshot(reply) => {
                let _ = reply.send(self.state.window_summary());
            }
        }
        Ok(())
    }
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
    let mut serial = Serial16550::new(COM1_PORT);
    // SAFETY: CPL 0 on x86_64.
    unsafe { serial.init() };
    let _ = writeln!(serial, "[metal-ticker] entered efi_main");

    // SAFETY: Valid UEFI `SystemTable` passed by firmware.
    let st = unsafe { &*system_table };
    let bs = unsafe { &*st.boot_services };
    // SAFETY: Configuration table is valid during Boot Services.
    let rsdp_phys =
        unsafe { st.find_acpi_rsdp() }.expect("ACPI RSDP missing from UEFI config tables");

    // 1. Exit UEFI Boot Services cleanly and parse memory map.
    let (mmap_len, desc_size) = loop {
        // SAFETY: Single-threaded BSP startup owns `UEFI_MMAP_BUF`.
        let mut map_size = core::mem::size_of_val(unsafe { &*ptr::addr_of!(UEFI_MMAP_BUF) });
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_ver = 0u32;
        let buf_ptr = ptr::addr_of_mut!(UEFI_MMAP_BUF).cast::<u8>();
        // SAFETY: Valid BootServices::get_memory_map call.
        let s = unsafe {
            (bs.get_memory_map)(
                &mut map_size,
                buf_ptr,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            )
        };
        assert!(s.is_success(), "GetMemoryMap failed: {s:?}");
        // SAFETY: Valid BootServices::exit_boot_services call.
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status.is_success() {
            break (map_size, desc_size);
        }
    };
    // SAFETY: CPL 0 immediately after ExitBootServices.
    unsafe { disable_interrupts() };

    // SAFETY: `UEFI_MMAP_BUF[..mmap_len]` was written by `GetMemoryMap`.
    let mmap_bytes =
        unsafe { slice::from_raw_parts(ptr::addr_of!(UEFI_MMAP_BUF).cast::<u8>(), mmap_len) };
    let memory_map = parse_uefi_memory_map(mmap_bytes, desc_size).expect("parse UEFI memory map");

    // 2. Parse ACPI MADT (Local APIC base) + MCFG (PCIe ECAM base).
    // SAFETY: Identity-mapped ACPI tables.
    let rsdp = parse_rsdp(unsafe { read_phys_slice(rsdp_phys, 36) }).expect("parse RSDP");
    let root_sdt_phys = rsdp.xsdt_addr.unwrap_or(rsdp.rsdt_addr);
    let root_bytes = unsafe { read_acpi_table(root_sdt_phys) };
    let mut table_addrs = [PhysAddr::ZERO; 64];
    let table_count = parse_root_sdt_entries(root_bytes, &mut table_addrs).expect("parse root");
    let mut lapic_phys = PhysAddr::new(0xFEE0_0000);
    let mut mcfg = None;
    for &addr in &table_addrs[..table_count] {
        // SAFETY: Identity-mapped ACPI table.
        let bytes = unsafe { read_acpi_table(addr) };
        if let Ok((hdr, _)) = parse_sdt_header(bytes) {
            if &hdr.signature == b"APIC" {
                lapic_phys = parse_madt(bytes).expect("parse MADT").local_apic_addr;
            } else if &hdr.signature == b"MCFG" {
                mcfg = Some(parse_mcfg(bytes).expect("parse MCFG"));
            }
        }
    }
    let mcfg = mcfg.expect("ACPI MCFG missing (required for PCIe ECAM)");
    let ecam_desc = *mcfg.regions().first().expect("MCFG has zero ECAM regions");

    // 3. Install BSP PerCpuBlock (`%gs:0`), `shardheap`, IDT, PIT TSC calibration, and Local APIC.
    BSP_PER_CPU.bind_self_ptr();
    let expected_self = (&BSP_PER_CPU as *const PerCpuBlock) as usize;
    // SAFETY: CPL 0 pinned `'static` `BSP_PER_CPU`.
    unsafe {
        write_gs_base(expected_self as u64);
        assert_eq!(read_per_cpu_self_ptr(), expected_self);
    }

    // SAFETY: Single-threaded BSP owns `FRAME_BITMAP`.
    let bitmap = unsafe { &mut *ptr::addr_of_mut!(FRAME_BITMAP) };
    let frames = PhysFrameAllocator::from_memory_map(&memory_map, &mut bitmap[..]);
    let free_bytes = (frames.free_frames() as u64) * 4096;
    let direct_map = DirectMapOffset::identity(1u64 << 46);
    // SAFETY: UEFI identity-maps usable RAM and PCI MMIO windows.
    unsafe {
        install_shardheap(frames, direct_map, None);
    }

    // SAFETY: CPL 0 with interrupts disabled.
    let cal = unsafe { calibrate_tsc() }.expect("calibrate TSC");
    let boot_tsc = rdtsc();
    let _ = install_shardheap_clock(cal, boot_tsc);
    // SAFETY: CPL 0 BSP setup.
    unsafe {
        install_idt();
        init_local_apic_timer(lapic_phys.as_u64() as usize);
    }

    // 4. Enumerate PCIe ECAM devices: auto-select AWS ENA or VirtIO-Net, NVMe or VirtIO-Blk, optional VirtIO-RNG.
    // SAFETY: ACPI MCFG ECAM window is identity-mapped under UEFI.
    let ecam = unsafe { EcamRegion::new(ecam_desc, direct_map) }.expect("map ECAM");
    let devices = ecam.enumerate_devices();
    let _ = writeln!(
        serial,
        "[metal-ticker] PCIe ECAM scanned: {} devices (RAM={} MiB)",
        devices.len(),
        free_bytes / (1024 * 1024)
    );

    let mut nic_opt: Option<MetalNetSmoltcp> = None;
    let mut wal_disk = WalDisk::None;
    let mut rng_seed: u64 = boot_tsc ^ 0x474C_4F4D_4D49_4F31;
    let bsp_apic_id = cpuid_initial_apic_id();
    const NET_IRQ_SLOT: u8 = 0;
    let net_msix_route = MsixRoute::new(
        bsp_apic_id,
        device_irq_vector(NET_IRQ_SLOT).expect("valid IRQ slot"),
    );

    for dev in &devices {
        if EnaDevice::matches(dev) && nic_opt.is_none() {
            let res = with_frame_provider(|p| unsafe {
                EnaDevice::init_with_msix(&ecam, dev, direct_map, p, Some(net_msix_route))
            })
            .expect("frame provider");
            match res {
                Ok(ena) => {
                    let _ = writeln!(
                        serial,
                        "[metal-ticker] initialized AWS ENA NIC (placement={:?}, msix={})",
                        ena.tx_placement(),
                        ena.msix_enabled()
                    );
                    nic_opt = Some(MetalNetSmoltcp::Ena(ena));
                }
                Err(e) => {
                    let _ = writeln!(serial, "[metal-ticker] AWS ENA init failed: {e:?}");
                }
            }
        } else if VirtioNet::matches(dev) && nic_opt.is_none() {
            let res = with_frame_provider(|p| unsafe {
                VirtioNet::init_with_msix(&ecam, dev, direct_map, p, Some(net_msix_route))
            })
            .expect("frame provider");
            if let Ok(vnet) = res {
                let _ = writeln!(
                    serial,
                    "[metal-ticker] initialized virtio-net NIC (msix={}, zero-copy-dma=true)",
                    vnet.msix_enabled()
                );
                nic_opt = Some(MetalNetSmoltcp::Virtio(vnet));
            }
        } else if VirtioRng::matches(dev) {
            let res =
                with_frame_provider(|p| unsafe { VirtioRng::init(&ecam, dev, direct_map, p) })
                    .expect("frame provider");
            if let Ok(mut rng) = res {
                let mut bytes = [0u8; 8];
                if rng.fill_bytes(&mut bytes).is_ok() {
                    rng_seed ^= u64::from_le_bytes(bytes);
                }
            }
        } else if NvmeController::matches(dev) && matches!(wal_disk, WalDisk::None) {
            let res = with_frame_provider(|p| unsafe {
                NvmeController::init(&ecam, dev, direct_map, p, 2)
            })
            .expect("frame provider");
            if let Ok(mut ctrl) = res {
                let ns = ctrl.namespace();
                // Claim only a small dedicated scratch WAL NVMe disk (<= 64 MiB) so we never
                // overwrite an OS/UEFI boot volume on AWS EBS or QEMU!
                if ns.capacity_bytes() >= 4096 && ns.capacity_bytes() <= 64 * 1024 * 1024 {
                    let mut qs = ctrl.take_io_queues();
                    if let Some(q) = qs.pop() {
                        let label = format!(
                            "PCIe NVMe ({}, {} MiB WAL)",
                            ctrl.serial_str(),
                            (ns.capacity_bytes() / (1024 * 1024)).max(1)
                        );
                        let _ = writeln!(serial, "[metal-ticker] mounted WAL on {label}");
                        wal_disk = WalDisk::Nvme {
                            queue: q,
                            next_lba: 0,
                            max_lbas: ns.lba_count,
                            lba_size: ns.lba_size,
                            label,
                        };
                    }
                }
            }
        } else if VirtioBlk::matches(dev) && matches!(wal_disk, WalDisk::None) {
            let res =
                with_frame_provider(|p| unsafe { VirtioBlk::init(&ecam, dev, direct_map, p) })
                    .expect("frame provider");
            if let Ok(b) = res
                && b.capacity_sectors() == SCRATCH_WAL_SECTORS
            {
                let _ = writeln!(
                    serial,
                    "[metal-ticker] mounted 4 MiB scratch virtio-blk WAL"
                );
                wal_disk = WalDisk::Virtio {
                    blk: b,
                    next_sector: 0,
                    max_sectors: SCRATCH_WAL_SECTORS,
                };
            }
        }
    }

    let mut nic = nic_opt.expect("no supported NIC (AWS ENA or virtio-net) found on PCIe bus");
    let mac = nic.mac_address();
    let nic_driver = nic.driver_name();
    rng_seed ^= u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0x5A, 0xA5]);

    // 6. Configure `smoltcp` Interface + DHCPv4 client socket (works on both AWS VPC and QEMU SLIRP).
    let mut iface_cfg = IfaceConfig::new(EthernetAddress(mac).into());
    iface_cfg.random_seed = rng_seed;
    let mut iface = Interface::new(iface_cfg, &mut nic, SmolInstant::from_millis(0));
    let mut sockets = SocketSet::new(vec![]);
    let dhcp_handle = sockets.add(dhcpv4::Socket::new());
    let mut server = HttpWsServer::new(&mut sockets);

    let clock = MetalClock::new(cal, boot_tsc, rdtsc);
    let idle = Arc::new(unsafe { ApicHltIdle::new() });
    let cfg = MetalExecutorConfig::spin(bsp_apic_id, clock).with_idle_strategy(idle);
    let executor = MetalExecutor::new(cfg);

    let wal_label = wal_disk.label();
    let msix_label = if nic.msix_enabled() { "MSI-X" } else { "poll" };
    let meta = RuntimeMetadata {
        net_desc: format!("{nic_driver} ({msix_label}, zero-copy DMA, DHCP pending)"),
        storage_desc: wal_label,
        allocator_desc: format!("shardheap ({} MiB phys)", free_bytes / (1024 * 1024)),
        target_desc: String::from("x86_64-unknown-uefi (zero-Linux)"),
    };

    let (final_reports, final_tx_drops) = executor.run(async move {
        let id_gen = Rc::new(ActorIdGenerator::new(NodeId(0), ShardId(0)));
        let runtime_handle = RuntimeHandle::new(MetalActorRuntime, Rc::clone(&id_gen));
        let dyn_boundary: Rc<dyn PollBoundary> = Rc::new(NoCatchBoundary);

        // Spawn 4 partitioned `actor-core` worker actors.
        let mut part_refs: Vec<LocalRef<PartitionMsg>> = Vec::with_capacity(NUM_PARTITIONS);
        let mut _part_tasks = Vec::with_capacity(NUM_PARTITIONS);
        for p in 0..NUM_PARTITIONS {
            let actor_id = id_gen.next_id();
            let (tx, rx) = local_mailbox::<PartitionMsg>(actor_id, MailboxConfig::bounded(512));
            let pref = LocalRef::new(tx);
            part_refs.push(pref.clone());
            let task = spawn_local({
                let rh = runtime_handle.clone();
                let db = Rc::clone(&dyn_boundary);
                let ig = Rc::clone(&id_gen);
                async move {
                    let _ = run_actor_with_handles(
                        actor_id,
                        move || PartitionActor {
                            state: PartitionState::new(p),
                        },
                        rx,
                        None,
                        Some(pref),
                        ActorConfig::default(),
                        MetalActorRuntime,
                        NoCatchBoundary,
                        rh,
                        db,
                        RunnerHooks {
                            id_gen: Some(ig),
                            ..RunnerHooks::default()
                        },
                    )
                    .await;
                }
            });
            _part_tasks.push(task);
        }

        let mut generator = TradeGenerator::new(rng_seed);
        let mut coord = CoordinatorState::new(meta);
        let mut leased_ip: Option<Ipv4Cidr> = None;
        let mut banner_printed = false;

        // Seed initial trades so the very first HTTP / WS request sees live Top-10 data.
        let base_epoch_ms: u64 = 1_766_000_000_000;
        let mut last_trade_ms: u64 = 0;
        let mut last_slide_ms: u64 = 0;
        let mut health_line = format!("ok driver={nic_driver} ip=pending\n");

        // Pre-warm 64 synthetic trades and emit slide #1 immediately.
        for _ in 0..64 {
            let t = generator.next_trade(base_epoch_ms);
            coord.trades_generated += 1;
            let _ = part_refs[t.partition].try_tell(PartitionMsg::Trade(t));
        }
        yield_now().await;
        let mut init_summaries = Vec::with_capacity(NUM_PARTITIONS);
        for pref in &part_refs {
            if let Ok(s) = pref.ask(PartitionMsg::Snapshot).await {
                init_summaries.push(s);
            }
        }
        let wal_msg = coord.publish_slide(&init_summaries, base_epoch_ms);
        if wal_disk.append_wal_frame(coord.reports_published, base_epoch_ms, wal_msg.as_bytes()) {
            coord.wal_frames_persisted += 1;
        }
        let mut latest_snap_json = coord.to_snapshot_json();
        let mut latest_ws_json = coord.to_ws_event_json();

        let mut shutdown_at_ms: Option<u64> = None;

        loop {
            let uptime_ms = now().as_nanos() / 1_000_000;
            let wall_ms = base_epoch_ms.saturating_add(uptime_ms);
            let ts = SmolInstant::from_millis(uptime_ms as i64);

            // 1. Poll smoltcp + DHCPv4 state machine.
            let activity = iface.poll(ts, &mut nic, &mut sockets);
            if let Some(event) = sockets.get_mut::<dhcpv4::Socket<'_>>(dhcp_handle).poll() {
                match event {
                    DhcpEvent::Configured(cfg) => {
                        iface.update_ip_addrs(|addrs| {
                            addrs.clear();
                            let _ = addrs.push(IpCidr::Ipv4(cfg.address));
                        });
                        if let Some(router) = cfg.router {
                            let _ = iface.routes_mut().add_default_ipv4_route(router);
                        }
                        leased_ip = Some(cfg.address);
                        coord.meta.net_desc = format!(
                            "{nic_driver} ({}, {msix_label}, zero-copy / mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                            cfg.address.address(),
                            mac[0],
                            mac[1],
                            mac[2],
                            mac[3],
                            mac[4],
                            mac[5]
                        );
                        health_line = format!(
                            "ok driver={nic_driver} ip={} port={LISTEN_PORT} reports={} wal={} msix={} msix_irqs={}\n",
                            cfg.address.address(),
                            coord.reports_published,
                            coord.wal_frames_persisted,
                            nic.msix_enabled(),
                            device_irq_count(NET_IRQ_SLOT)
                        );
                        if !banner_printed {
                            banner_printed = true;
                            let mut s = Serial16550::new(COM1_PORT);
                            let _ = writeln!(
                                s,
                                "[metal-ticker] DHCPv4 lease acquired: {} (gw={:?})",
                                cfg.address, cfg.router
                            );
                            let _ = writeln!(
                                s,
                                "[metal-ticker] READY http://{}:{LISTEN_PORT}/ (driver={nic_driver}, msix={}, wal={})",
                                cfg.address.address(),
                                nic.msix_enabled(),
                                wal_disk.label()
                            );
                        }
                    }
                    DhcpEvent::Deconfigured => {
                        iface.update_ip_addrs(|addrs| addrs.clear());
                        iface.routes_mut().remove_default_ipv4_route();
                        leased_ip = None;
                    }
                }
            }

            // Fallback to QEMU SLIRP default IP if no DHCP reply arrives within 3 seconds.
            if leased_ip.is_none() && uptime_ms >= 3_000 {
                let fallback = Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24);
                iface.update_ip_addrs(|addrs| {
                    addrs.clear();
                    let _ = addrs.push(IpCidr::Ipv4(fallback));
                });
                let _ = iface
                    .routes_mut()
                    .add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2));
                leased_ip = Some(fallback);
                coord.meta.net_desc = format!("{nic_driver} (10.0.2.15 static fallback)");
                health_line = format!(
                    "ok driver={nic_driver} ip=10.0.2.15 port={LISTEN_PORT} reports={} wal={} msix={} msix_irqs={}\n",
                    coord.reports_published,
                    coord.wal_frames_persisted,
                    nic.msix_enabled(),
                    device_irq_count(NET_IRQ_SLOT)
                );
                if !banner_printed {
                    banner_printed = true;
                    let mut s = Serial16550::new(COM1_PORT);
                    let _ = writeln!(
                        s,
                        "[metal-ticker] READY http://10.0.2.15:{LISTEN_PORT}/ (driver={nic_driver}, msix={}, fallback)",
                        nic.msix_enabled()
                    );
                }
            }

            // 2. Advance HTTP/1.1 + RFC 6455 WebSocket connections.
            let fx = server.poll(
                &mut sockets,
                wall_ms,
                &latest_snap_json,
                &latest_ws_json,
                &health_line,
            );
            let had_injected_trades = !fx.injected_trades.is_empty();
            for trade in fx.injected_trades {
                coord.trades_injected += 1;
                let _ = part_refs[trade.partition].try_tell(PartitionMsg::Trade(trade));
            }
            if fx.shutdown_requested && shutdown_at_ms.is_none() {
                shutdown_at_ms = Some(uptime_ms);
            }

            // 3. Generate a burst of synthetic trades every 100 ms (~80 trades/sec).
            if uptime_ms.saturating_sub(last_trade_ms) >= 100 {
                last_trade_ms = uptime_ms;
                for _ in 0..8 {
                    let t = generator.next_trade(wall_ms);
                    coord.trades_generated += 1;
                    let _ = part_refs[t.partition].try_tell(PartitionMsg::Trade(t));
                }
            }

            // 4. Emit a cross-partition Top-10 slide + WAL frame + WebSocket broadcast every 1s.
            if uptime_ms.saturating_sub(last_slide_ms) >= SLIDE_MS {
                last_slide_ms = uptime_ms;
                let mut summaries = Vec::with_capacity(NUM_PARTITIONS);
                for pref in &part_refs {
                    if let Ok(s) = pref.ask(PartitionMsg::Snapshot).await {
                        summaries.push(s);
                    }
                }
                let wal_summary = coord.publish_slide(&summaries, wall_ms);
                if wal_disk.append_wal_frame(
                    coord.reports_published,
                    wall_ms,
                    wal_summary.as_bytes(),
                ) {
                    coord.wal_frames_persisted += 1;
                }
                latest_snap_json = coord.to_snapshot_json();
                latest_ws_json = coord.to_ws_event_json();
                let ip_str = leased_ip
                    .map(|c| format!("{}", c.address()))
                    .unwrap_or_else(|| String::from("pending"));
                health_line = format!(
                    "ok driver={nic_driver} ip={ip_str} port={LISTEN_PORT} reports={} wal={} ws={} msix={} msix_irqs={}\n",
                    coord.reports_published,
                    coord.wal_frames_persisted,
                    server.ws_client_count(),
                    nic.msix_enabled(),
                    device_irq_count(NET_IRQ_SLOT)
                );
                server.broadcast_ws_text(&latest_ws_json);
            }

            // 5. Flush all queued HTTP/WS replies onto the NIC immediately before parking.
            let flush_ms = now().as_nanos() / 1_000_000;
            let flush_ts = SmolInstant::from_millis(flush_ms as i64);
            let flush_activity = iface.poll(flush_ts, &mut nic, &mut sockets);

            if let Some(shut_ms) = shutdown_at_ms
                && flush_ms.saturating_sub(shut_ms) >= 40
            {
                break (coord.reports_published, nic.tx_drops());
            }

            if matches!(activity, PollResult::SocketStateChanged)
                || matches!(flush_activity, PollResult::SocketStateChanged)
                || had_injected_trades
            {
                yield_now().await;
            } else {
                // Compute exact time until next scheduled trade burst, slide, or smoltcp timer.
                let next_trade_ms = 100u64.saturating_sub(flush_ms.saturating_sub(last_trade_ms));
                let next_slide_ms =
                    SLIDE_MS.saturating_sub(flush_ms.saturating_sub(last_slide_ms));
                let mut wait_budget = Duration::from_millis(next_trade_ms.min(next_slide_ms));
                if let Some(smol_delay) = iface.poll_delay(flush_ts, &sockets) {
                    wait_budget = wait_budget.min(Duration::from_micros(smol_delay.total_micros()));
                }
                if shutdown_at_ms.is_some() {
                    wait_budget = wait_budget.min(Duration::from_millis(5));
                }
                if wait_budget.is_zero() {
                    yield_now().await;
                } else if nic.msix_enabled() {
                    // Park race-free in hardware `STI; HLT`: wakes in microseconds on
                    // PCIe MSI-X RX interrupt or exactly on `wait_budget` via LAPIC timer.
                    let _ = timeout(
                        wait_budget,
                        wait_for_device_irq(NET_IRQ_SLOT, || {
                            nic.arm_rx_irq();
                            nic.has_rx_pending()
                        }),
                    )
                    .await;
                    nic.disarm_rx_irq();
                } else {
                    sleep(wait_budget.min(Duration::from_millis(2))).await;
                }
            }
        }
    });

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = Serial16550::new(COM1_PORT);
        let _ = writeln!(
            s,
            "[metal-ticker] shutdown summary: reports={final_reports}, msix_irqs={}, tx_drops={final_tx_drops}",
            device_irq_count(NET_IRQ_SLOT)
        );
        let _ = writeln!(s, "GLOMMIO_METAL_TICKER_SMOKE_PASS");
        // SAFETY: CPL 0 QEMU debug exit I/O port.
        unsafe { glommio_metal_hal::arch::x86_64::qemu_debug_exit(0x10) };
    }

    #[cfg(not(feature = "qemu-exit"))]
    {
        let _ = (final_reports, final_tx_drops);
        loop {
            // SAFETY: Halting permanently on exit.
            unsafe { disable_interrupts() };
            core::hint::spin_loop();
        }
    }
}
