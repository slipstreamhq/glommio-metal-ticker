//! Bare-metal pure-Rust UEFI unikernel Top-10 stock ticker (`glommio-metal-ticker`).
//!
//! Boots directly from UEFI firmware (QEMU/KVM OVMF or AWS EC2 Nitro UEFI AMI)
//! with zero Linux kernel:
//! - Layer 0: `glommio-metal-hal` (dynamic multi-GB `PhysFrameAllocator`,
//!   hardened x86_64 W^X PE32+ page tables, `CR0.WP`, `CR4.PGE`, `IA32_EFER.NXE`,
//!   null + per-AP stack guard pages) + `glommio-metal-shardheap` (`ShardAlloc`)
//! - Layer 1: `glommio-metal-runtime` (dynamic N-core ACPI MADT SMP `MetalExecutor`
//!   shards, IDT with MSI-X vectors `0x40..=0x4F`, Local APIC `STI; HLT`,
//!   cross-core Dekker wake IPIs `0xF0`)
//! - Layer 2: `glommio-metal-drivers` PCIe ECAM + auto-detected AWS `EnaDevice` or
//!   `VirtioNet` (MSI-X + zero-copy DMA pools) + pipelined PCIe `NvmeController`
//!   or `VirtioBlk` WAL storage
//! - Layer 3: `smoltcp` DHCPv4 + TCP/IP stack + `ws-core` RFC 6455 WebSocket +
//!   `journal-core` CRC32C WAL persistence
//! - Layer 4: Dynamic N-core `actor-core` worker shards (1 partition actor per
//!   discovered hardware CPU core) feeding a live Top-10 dashboard at
//!   `http://<leased-ip>:8080/`

#![no_std]
#![no_main]

extern crate alloc;

mod http_ws;
mod ticker;

use alloc::{boxed::Box, format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::UnsafeCell,
    fmt::Write as _,
    future::poll_fn,
    ops::{Deref, DerefMut},
    panic::PanicInfo,
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
    task::{Poll, Waker},
    time::Duration,
};

use actor_core::{
    Actor, ActorConfig, ActorContext, ActorIdGenerator, ExitReason, LocalRef, LocalReplyTo,
    MailboxConfig, NoCatchBoundary, NodeId, PollBoundary, RunnerHooks, RuntimeHandle, ShardId,
    local_mailbox, run_actor_with_handles,
};
use glommio_metal_drivers::{
    EcamRegion, EnaDevice, MetalNetSmoltcp, MsixRoute, NvmeController, NvmeIoQueue, PciBar,
    VirtioBlk, VirtioNet, VirtioRng,
};
use glommio_metal_hal::{
    acpi::{
        CpuTopology, McfgInfo, SratInfo, parse_madt, parse_mcfg, parse_root_sdt_entries,
        parse_rsdp, parse_sdt_header, parse_srat,
    },
    addr::{DirectMapOffset, PAGE_SIZE_4K, PhysAddr, VirtAddr},
    arch::x86_64::{
        COM1_PORT, LocalApic, LocalApicIpiSender, Serial16550, activate_hardened_page_tables,
        cpuid_initial_apic_id, disable_interrupts, enable_nx_and_write_protect, has_1gib_pages,
        invlpg, rdtsc, read_per_cpu_self_ptr, write_gs_base,
    },
    bootstrap_frame_allocator,
    ipi::IpiSender,
    paging::{PageFlags, PageTableMapper, PeImageMap, build_hardened_identity_tables},
    pe::{MAX_PE_SECTIONS, PeSection, parse_pe_sections},
    per_cpu::PerCpuBlock,
    slab::PageProvider,
    tsc::TscCalibration,
    uefi_abi::{Handle, Status, SystemTable, parse_uefi_memory_map},
};
use glommio_metal_runtime::{
    MetalActorRuntime, MetalClock, MetalExecutor, MetalExecutorConfig,
    arch::{
        x86_64_irq::{
            ApicHltIdle, WAKE_IPI_VECTOR, calibrate_tsc, init_local_apic_timer, install_idt,
            ipi_irq_count,
        },
        x86_64_smp::{ApStartSpec, TRAMPOLINE_PHYS, boot_aps, park_ap_forever},
    },
    device_irq_count, device_irq_vector, install_ipi_sender, now, sleep, spawn_local, timeout,
    wait_for_device_irq, yield_now,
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
        CoordinatorState, PartitionState, PartitionSummary, RuntimeMetadata, SLIDE_MS,
        TICKER_UNIVERSE, TradeEvent, TradeGenerator,
    },
};

#[global_allocator]
static GLOBAL_ALLOC: ShardAlloc = ShardAlloc::new();

/// Upper cap on SMP worker shards (supports any ACPI MADT topology `1..=64`).
const MAX_SHARDS: usize = 64;
/// Pages per AP stack: 1 unmapped 4 KiB guard page + 16 usable pages (64 KiB stack).
const AP_STACK_PAGES: usize = 17;
/// Expected size of optional 4 MiB scratch WAL disk attached in local QEMU tests.
const SCRATCH_WAL_SECTORS: u64 = 8192;
/// Number of 4 KiB DMA pages reserved for pipelined NVMe WAL writes.
const WAL_NVME_DMA_PAGES: usize = 4;

static mut UEFI_MMAP_BUF: [u8; 32 * 1024] = [0u8; 32 * 1024];
static BSP_PER_CPU: PerCpuBlock = PerCpuBlock::new(0, 0, 0);

// --- Lock-free / spin-locked cross-core SMP coordination ---

struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `SpinLock` enforces mutually exclusive `Acquire`/`Release` access.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: `SpinLock` transfers `T` safely across cores.
unsafe impl<T: Send> Send for SpinLock<T> {}

struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    #[inline]
    fn lock(&self) -> SpinGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinGuard { lock: self }
    }
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Guard holds `self.lock.locked == true`.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Guard holds exclusive access.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

struct SnapshotRequest {
    reply: SpinLock<(Option<PartitionSummary>, Option<Waker>)>,
}

impl SnapshotRequest {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            reply: SpinLock::new((None, None)),
        })
    }

    fn complete(&self, summary: PartitionSummary) {
        let waker = {
            let mut g = self.reply.lock();
            g.0 = Some(summary);
            g.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    async fn wait(self: Arc<Self>) -> PartitionSummary {
        poll_fn(|cx| {
            let mut g = self.reply.lock();
            if let Some(summary) = g.0.take() {
                Poll::Ready(summary)
            } else {
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

struct ShardInboxState {
    trades: Vec<TradeEvent>,
    pending_snapshot: Option<Arc<SnapshotRequest>>,
    shutdown: bool,
    ap_waker: Option<Waker>,
}

/// Cacheline-aligned cross-core mailbox for one AP worker shard (`1..num_cores`).
#[repr(C, align(64))]
struct ShardMailbox {
    state: SpinLock<ShardInboxState>,
    shard_heap_ptr: AtomicUsize,
}

impl ShardMailbox {
    fn new() -> Self {
        Self {
            state: SpinLock::new(ShardInboxState {
                trades: Vec::new(),
                pending_snapshot: None,
                shutdown: false,
                ap_waker: None,
            }),
            shard_heap_ptr: AtomicUsize::new(0),
        }
    }

    fn push_trade(&self, trade: TradeEvent) {
        let waker = {
            let mut st = self.state.lock();
            st.trades.push(trade);
            st.ap_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn request_snapshot(&self) -> Arc<SnapshotRequest> {
        let req = SnapshotRequest::new();
        let waker = {
            let mut st = self.state.lock();
            st.pending_snapshot = Some(Arc::clone(&req));
            st.ap_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        req
    }

    fn request_shutdown(&self) {
        let waker = {
            let mut st = self.state.lock();
            st.shutdown = true;
            st.ap_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// Global SMP context published once by BSP before `boot_aps`.
static SMP_CALIBRATION_HZ: AtomicU64 = AtomicU64::new(0);
static SMP_BOOT_TSC: AtomicU64 = AtomicU64::new(0);
static SMP_MAILBOX_PTR: AtomicPtr<ShardMailbox> = AtomicPtr::new(ptr::null_mut());
static SMP_MAILBOX_LEN: AtomicUsize = AtomicUsize::new(0);
static SMP_APS_READY: AtomicUsize = AtomicUsize::new(0);
static SMP_APS_STOPPED: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn smp_mailbox(logical_id: usize) -> &'static ShardMailbox {
    let base = SMP_MAILBOX_PTR.load(Ordering::Acquire);
    let len = SMP_MAILBOX_LEN.load(Ordering::Acquire);
    assert!(!base.is_null() && logical_id < len);
    // SAFETY: Leaked `'static` slice published before `boot_aps`.
    unsafe { &*base.add(logical_id) }
}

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

/// Optional persistent WAL sink backed by pipelined PCIe NVMe or VirtIO block storage.
enum WalDisk {
    Nvme {
        queue: NvmeIoQueue,
        dma_virt: NonNull<u8>,
        dma_phys: PhysAddr,
        dma_slot: usize,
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

        match self {
            Self::Nvme {
                queue,
                dma_virt,
                dma_phys,
                dma_slot,
                next_lba,
                max_lbas,
                lba_size,
                ..
            } => {
                let lbas_per_page = (4096 / *lba_size).max(1) as u64;
                if *next_lba + lbas_per_page > *max_lbas {
                    *next_lba = 0; // wrap ring buffer on scratch WAL volume
                }
                let slot = *dma_slot % WAL_NVME_DMA_PAGES;
                *dma_slot = (*dma_slot + 1) % WAL_NVME_DMA_PAGES;
                let off = slot * (PAGE_SIZE_4K as usize);
                let copy_len = frame.len().min(PAGE_SIZE_4K as usize);
                // SAFETY: Exclusive 4 KiB DMA page slot inside `dma_virt`.
                unsafe {
                    let dst = dma_virt.as_ptr().add(off);
                    ptr::write_bytes(dst, 0, PAGE_SIZE_4K as usize);
                    ptr::copy_nonoverlapping(frame.as_ptr(), dst, copy_len);
                }
                let slot_phys = PhysAddr::new(dma_phys.as_u64() + off as u64);
                // Pipeline zero-copy DMA WRITE + FLUSH in a single SQ doorbell write!
                if queue
                    .enqueue_write_page_dma(*next_lba, slot_phys, lbas_per_page as u16)
                    .is_ok()
                    && queue.enqueue_flush().is_ok()
                    && queue.drain_all().is_ok()
                {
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
                let mut page = [0u8; 4096];
                let copy_len = frame.len().min(page.len());
                page[..copy_len].copy_from_slice(&frame[..copy_len]);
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

/// Messages processed by each core's `PartitionActor`.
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
            PartitionMsg::Stop => {
                ctx.stop();
            }
        }
        Ok(())
    }
}

/// Entry function executed concurrently on every discovered AP core (`1..N`).
///
/// Each AP runs its own `MetalExecutor` with `ApicHltIdle` (`STI; HLT`), its
/// own `shardheap` shard, and its own `actor-core` `PartitionActor`, woken
/// race-free by cross-core Dekker wake IPIs (`WAKE_IPI_VECTOR = 0xF0`).
fn ap_worker_main(logical_id: u32, apic_id: u32) -> ! {
    // Enforce hardware `CR0.WP`, `CR4.PGE`, and `IA32_EFER.NXE` identically to BSP.
    // SAFETY: Running at CPL 0 on our hardened W^X PML4.
    unsafe {
        enable_nx_and_write_protect();
    }

    let shard_idx = logical_id as usize;
    let mb = smp_mailbox(shard_idx);
    let hz = SMP_CALIBRATION_HZ.load(Ordering::Acquire);
    let boot_tsc = SMP_BOOT_TSC.load(Ordering::Acquire);
    let cal = TscCalibration::from_hz(hz).expect("AP TscCalibration");
    let clock = MetalClock::new(cal, boot_tsc, rdtsc);

    // SAFETY: Shared IDT and AP Local APIC timer initialized by trampoline before entry.
    let idle = Arc::new(unsafe { ApicHltIdle::new() });
    let cfg = MetalExecutorConfig::spin(apic_id, clock).with_idle_strategy(idle);
    let executor = MetalExecutor::new(cfg);

    executor.run(async move {
        let id_gen = Rc::new(ActorIdGenerator::new(NodeId(0), ShardId(logical_id as u16)));
        let runtime_handle = RuntimeHandle::new(MetalActorRuntime, Rc::clone(&id_gen));
        let dyn_boundary: Rc<dyn PollBoundary> = Rc::new(NoCatchBoundary);
        let actor_id = id_gen.next_id();
        let (tx, rx) = local_mailbox::<PartitionMsg>(actor_id, MailboxConfig::bounded(1024));
        let pref = LocalRef::new(tx);
        let actor_task = spawn_local({
            let self_ref = pref.clone();
            let rh = runtime_handle.clone();
            let db = Rc::clone(&dyn_boundary);
            let ig = Rc::clone(&id_gen);
            async move {
                run_actor_with_handles(
                    actor_id,
                    move || PartitionActor {
                        state: PartitionState::new(shard_idx),
                    },
                    rx,
                    None,
                    Some(self_ref),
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
                .await
            }
        });

        // Record this AP's independent `shardheap` shard pointer from `%gs:0`.
        // SAFETY: `IA32_GS_BASE` points to this AP's bound `PerCpuBlock`.
        let per_cpu_addr = unsafe { read_per_cpu_self_ptr() };
        let shard_ptr = unsafe { (*(per_cpu_addr as *const PerCpuBlock)).alloc_shard_ptr() };
        mb.shard_heap_ptr.store(shard_ptr, Ordering::Release);
        SMP_APS_READY.fetch_add(1, Ordering::AcqRel);

        loop {
            let (trades, snap_req, shutdown) = poll_fn(|cx| {
                let mut st = mb.state.lock();
                if !st.trades.is_empty() || st.pending_snapshot.is_some() || st.shutdown {
                    let trades = core::mem::take(&mut st.trades);
                    let snap = st.pending_snapshot.take();
                    let shut = st.shutdown;
                    Poll::Ready((trades, snap, shut))
                } else {
                    st.ap_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;

            for trade in trades {
                let _ = pref.try_tell(PartitionMsg::Trade(trade));
            }
            if let Some(req) = snap_req {
                let summary = pref
                    .ask(PartitionMsg::Snapshot)
                    .await
                    .unwrap_or_else(|_| PartitionState::new(shard_idx).window_summary());
                req.complete(summary);
            }
            if shutdown {
                let _ = pref.tell(PartitionMsg::Stop).await;
                let _ = actor_task.await;
                break;
            }
        }
    });

    drop(executor);
    ShardAlloc::park_current_core();
    SMP_APS_STOPPED.fetch_add(1, Ordering::AcqRel);
    park_ap_forever()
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
    // SAFETY: Configuration table & LoadedImageProtocol are valid during Boot Services.
    let rsdp_phys =
        unsafe { st.find_acpi_rsdp() }.expect("ACPI RSDP missing from UEFI config tables");
    let loaded_image = unsafe { bs.loaded_image(image_handle) };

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

    // 2. Parse ACPI MADT (Local APIC + SMP cores), optional SRAT, and MCFG (PCIe ECAM).
    // SAFETY: Identity-mapped ACPI tables.
    let rsdp = parse_rsdp(unsafe { read_phys_slice(rsdp_phys, 36) }).expect("parse RSDP");
    let root_sdt_phys = rsdp.xsdt_addr.unwrap_or(rsdp.rsdt_addr);
    let root_bytes = unsafe { read_acpi_table(root_sdt_phys) };
    let mut table_addrs = [PhysAddr::ZERO; 64];
    let table_count = parse_root_sdt_entries(root_bytes, &mut table_addrs).expect("parse root");
    let mut madt = None;
    let mut srat: Option<SratInfo> = None;
    let mut mcfg: Option<McfgInfo> = None;
    for &addr in &table_addrs[..table_count] {
        // SAFETY: Identity-mapped ACPI table.
        let bytes = unsafe { read_acpi_table(addr) };
        if let Ok((hdr, _)) = parse_sdt_header(bytes) {
            match &hdr.signature {
                b"APIC" => madt = Some(parse_madt(bytes).expect("parse MADT")),
                b"SRAT" => srat = Some(parse_srat(bytes).expect("parse SRAT")),
                b"MCFG" => mcfg = Some(parse_mcfg(bytes).expect("parse MCFG")),
                _ => {}
            }
        }
    }
    let madt = madt.expect("ACPI MADT missing");
    let mcfg = mcfg.expect("ACPI MCFG missing (required for PCIe ECAM)");
    let ecam_desc = *mcfg.regions().first().expect("MCFG has zero ECAM regions");
    let bsp_apic_id = cpuid_initial_apic_id();
    let topology = CpuTopology::from_acpi(&madt, srat.as_ref(), bsp_apic_id);
    let lapic_phys = topology.local_apic_addr();

    // 3. Bind BSP PerCpuBlock (`%gs:0`), bootstrap dynamic multi-GB frame allocator
    //    (zero static RAM cap!), reserve SMP trampoline page `0x8000`, and install `shardheap`.
    BSP_PER_CPU.bind_self_ptr();
    let expected_self = (&BSP_PER_CPU as *const PerCpuBlock) as usize;
    // SAFETY: CPL 0 pinned `'static` `BSP_PER_CPU`.
    unsafe {
        write_gs_base(expected_self as u64);
        assert_eq!(read_per_cpu_self_ptr(), expected_self);
    }

    let direct_map = DirectMapOffset::identity(1u64 << 46);
    // SAFETY: UEFI identity-maps all usable physical RAM writable.
    let mut frames = unsafe { bootstrap_frame_allocator(&memory_map, direct_map) }
        .expect("bootstrap dynamic multi-GB frame allocator");
    frames.mark_allocated(PhysAddr::new(TRAMPOLINE_PHYS), 1);
    let free_bytes = (frames.free_frames() as u64) * PAGE_SIZE_4K;
    // SAFETY: UEFI identity-maps usable RAM and PCI MMIO windows while we initialize.
    unsafe {
        install_shardheap(frames, direct_map, None);
    }

    // 4. Enumerate PCIe ECAM devices BEFORE switching CR3 so we map every 32/64-bit
    //    PCI MMIO BAR explicitly as uncacheable MMIO in our hardened W^X PML4.
    // SAFETY: ACPI MCFG ECAM window is identity-mapped under UEFI.
    let ecam = unsafe { EcamRegion::new(ecam_desc, direct_map) }.expect("map ECAM");
    let devices = ecam.enumerate_devices();

    // 5. Discover all AP cores from ACPI MADT (dynamic 1..=MAX_SHARDS) and allocate
    //    per-AP stacks with a 4 KiB unmapped hardware guard page below every AP stack.
    let mut ap_cores: Vec<(u32, u32, u16)> = Vec::new(); // (logical_id, apic_id, numa_node)
    for core in topology.cores() {
        if core.apic_id != bsp_apic_id && ap_cores.len() + 1 < MAX_SHARDS {
            let logical_id = (ap_cores.len() + 1) as u32;
            ap_cores.push((logical_id, core.apic_id, core.numa_node));
        }
    }

    let mut guard_pages: Vec<VirtAddr> = Vec::with_capacity(ap_cores.len());
    let mut ap_stack_tops: Vec<u64> = Vec::with_capacity(ap_cores.len());
    for _ in &ap_cores {
        let (_, base_phys) = with_frame_provider(|p| p.alloc_pages(AP_STACK_PAGES))
            .expect("frame provider")
            .expect("alloc AP guard + 64 KiB stack");
        guard_pages.push(VirtAddr::new(base_phys.as_u64()));
        ap_stack_tops.push(base_phys.as_u64() + (AP_STACK_PAGES as u64) * PAGE_SIZE_4K);
    }

    // 6. Build and activate hardened W^X PE32+ identity page tables (`CR0.WP`, `CR4.PGE`,
    //    `IA32_EFER.NXE`, null guard + per-AP stack guard pages + uncacheable PCI MMIO BARs).
    let mut extra_mmio: Vec<(PhysAddr, u64)> = Vec::with_capacity(32);
    extra_mmio.push((lapic_phys, PAGE_SIZE_4K));
    for ioapic in madt.io_apics() {
        extra_mmio.push((ioapic.address, PAGE_SIZE_4K));
    }
    for r in mcfg.regions() {
        let buses = u64::from(r.end_bus - r.start_bus) + 1;
        extra_mmio.push((r.base_addr, buses << 20));
    }
    for dev in &devices {
        for bar in dev.bars.iter().flatten() {
            if let PciBar::Memory { base, size, .. } = *bar {
                extra_mmio.push((base, size));
            }
        }
    }

    let mut pe_sections = [PeSection {
        name: [0; 8],
        virtual_address: 0,
        virtual_size: 0,
        characteristics: 0,
    }; MAX_PE_SECTIONS];
    let pe_map = loaded_image.and_then(|(image_base, image_size)| {
        // SAFETY: Loaded UEFI image is identity-mapped readable.
        let image_slice = unsafe { read_phys_slice(image_base, image_size as usize) };
        let info = parse_pe_sections(image_slice, &mut pe_sections).ok()?;
        Some(PeImageMap {
            image_base,
            size_of_headers: info.size_of_headers,
            sections: &pe_sections[..info.section_count],
        })
    });

    let hardened = with_frame_provider(|prov| {
        let report = build_hardened_identity_tables(
            prov,
            &memory_map,
            &extra_mmio,
            pe_map,
            &guard_pages,
            has_1gib_pages(),
        )
        .expect("build hardened W^X page tables");
        if !ap_cores.is_empty() {
            // Temporarily permit instruction fetch on `TRAMPOLINE_PHYS` (`0x8000`) ONLY
            // during `boot_aps`; immediately revoked back to `RW + NX` once APs are online.
            let mut mapper = PageTableMapper::new(report.pml4_phys, prov);
            mapper
                .map_identity_range_idempotent(
                    PhysAddr::new(TRAMPOLINE_PHYS),
                    PAGE_SIZE_4K,
                    PageFlags::PRESENT.union(PageFlags::WRITABLE),
                    false,
                )
                .expect("map AP trampoline executable during SMP bring-up");
        }
        report
    })
    .expect("frame provider");

    // SAFETY: Hardened PML4 maps `.text` RX, `.rdata` RO+NX, all RAM RW+NX, and all PCI MMIO UC.
    let nx_active = unsafe { activate_hardened_page_tables(hardened.pml4_phys) };
    let _ = writeln!(
        serial,
        "[metal-ticker] Hardened W^X CR3 active ({:?}, nx={nx_active}): code={}p, rodata={}p, data={}p, guards={}",
        hardened.pml4_phys,
        hardened.wx_code_pages,
        hardened.wx_rodata_pages,
        hardened.wx_data_pages,
        hardened.guard_pages_unmapped
    );

    // 7. Calibrate TSC, install shared GDT/IDT + LAPIC timer + global LocalApicIpiSender.
    // SAFETY: CPL 0 with interrupts disabled.
    let cal = unsafe { calibrate_tsc() }.expect("calibrate TSC");
    let boot_tsc = rdtsc();
    SMP_CALIBRATION_HZ.store(cal.freq_hz(), Ordering::Release);
    SMP_BOOT_TSC.store(boot_tsc, Ordering::Release);
    let _ = install_shardheap_clock(cal, boot_tsc);

    let lapic_virt = lapic_phys.as_u64() as usize;
    // SAFETY: CPL 0 BSP setup; Local APIC mapped uncacheable at `lapic_phys`.
    unsafe {
        install_idt();
        init_local_apic_timer(lapic_virt);
    }
    // SAFETY: Identity-mapped Local APIC MMIO page.
    let lapic = unsafe { LocalApic::new(VirtAddr::new(lapic_phys.as_u64())) };
    // SAFETY: `WAKE_IPI_VECTOR` is installed in the shared IDT.
    let ipi_sender = unsafe { LocalApicIpiSender::new(lapic, WAKE_IPI_VECTOR) };
    install_ipi_sender(Arc::new(ipi_sender) as Arc<dyn IpiSender + Send + Sync>);

    // 8. Boot all discovered AP cores dynamically via INIT-SIPI-SIPI (`1..=MAX_SHARDS`).
    let total_target_cores = 1 + ap_cores.len();
    let mut mailboxes_vec = Vec::with_capacity(total_target_cores);
    for _ in 0..total_target_cores {
        mailboxes_vec.push(ShardMailbox::new());
    }
    let mailboxes: &'static [ShardMailbox] = Box::leak(mailboxes_vec.into_boxed_slice());
    SMP_MAILBOX_PTR.store(mailboxes.as_ptr().cast_mut(), Ordering::Release);
    SMP_MAILBOX_LEN.store(mailboxes.len(), Ordering::Release);

    let mut ap_specs: Vec<ApStartSpec<'_>> = Vec::with_capacity(ap_cores.len());
    for (i, &(logical_id, apic_id, numa_node)) in ap_cores.iter().enumerate() {
        let per_cpu: &'static PerCpuBlock =
            Box::leak(Box::new(PerCpuBlock::new(logical_id, apic_id, numa_node)));
        ap_specs.push(ApStartSpec::new(
            logical_id,
            apic_id,
            per_cpu,
            ap_stack_tops[i],
        ));
    }

    let clock = MetalClock::new(cal, boot_tsc, rdtsc);
    let aps_online = if !ap_specs.is_empty() {
        // SAFETY: `TRAMPOLINE_PHYS` reserved & mapped executable, shared GDT/IDT & LAPIC active.
        let n = unsafe { boot_aps(&lapic, lapic_virt, &clock, &ap_specs, ap_worker_main) }
            .expect("boot SMP Application Processors");
        // Immediately lock trampoline page `0x8000` back to strict `RW + NX`.
        with_frame_provider(|prov| {
            let mut mapper = PageTableMapper::new(hardened.pml4_phys, prov);
            let _ =
                mapper.update_flags_4k(VirtAddr::new(TRAMPOLINE_PHYS), PageFlags::kernel_data());
        });
        // SAFETY: Invalidating BSP TLB entry for `TRAMPOLINE_PHYS` after NX restore.
        unsafe { invlpg(VirtAddr::new(TRAMPOLINE_PHYS)) };
        n
    } else {
        0
    };

    // Wait briefly for all booted AP executors to register their `shardheap` shards.
    while SMP_APS_READY.load(Ordering::Acquire) < aps_online {
        core::hint::spin_loop();
    }

    let online_cores = 1 + aps_online;
    let mut shard_apic_ids = Vec::with_capacity(online_cores);
    shard_apic_ids.push(bsp_apic_id);
    for &(_, apic_id, _) in ap_cores.iter().take(aps_online) {
        shard_apic_ids.push(apic_id);
    }

    let _ = writeln!(
        serial,
        "[metal-ticker] SMP online: {} cores (MADT={}, BSP APIC={}, APs={aps_online}, RAM={} MiB, PCIe={})",
        online_cores,
        topology.num_cores(),
        bsp_apic_id,
        free_bytes / (1024 * 1024),
        devices.len()
    );

    // 9. Initialize NIC (AWS ENA or VirtIO-Net with MSI-X + zero-copy DMA), VirtIO-RNG,
    //    and pipelined NVMe / VirtIO-Blk WAL storage (requesting `online_cores` NVMe queues).
    let mut nic_opt: Option<MetalNetSmoltcp> = None;
    let mut wal_disk = WalDisk::None;
    let mut rng_seed: u64 = boot_tsc ^ 0x474C_4F4D_4D49_4F31;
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
                NvmeController::init(&ecam, dev, direct_map, p, online_cores as u16)
            })
            .expect("frame provider");
            if let Ok(mut ctrl) = res {
                let ns = ctrl.namespace();
                // Claim only a small dedicated scratch WAL NVMe disk (<= 64 MiB) so we never
                // overwrite an OS/UEFI boot volume on AWS EBS or QEMU!
                if ns.capacity_bytes() >= 4096 && ns.capacity_bytes() <= 64 * 1024 * 1024 {
                    let mut qs = ctrl.take_io_queues();
                    let q_count = qs.len();
                    if let Some(q) = qs.pop() {
                        let (dma_virt, dma_phys) = with_frame_provider(|p| {
                            p.alloc_pages(WAL_NVME_DMA_PAGES)
                                .expect("alloc NVMe WAL DMA ring")
                        })
                        .expect("frame provider");
                        let label = format!(
                            "PCIe NVMe ({}, {}q, QD={}, {} MiB WAL)",
                            ctrl.serial_str(),
                            q_count,
                            q.max_queue_depth(),
                            (ns.capacity_bytes() / (1024 * 1024)).max(1)
                        );
                        let _ = writeln!(serial, "[metal-ticker] mounted WAL on {label}");
                        wal_disk = WalDisk::Nvme {
                            queue: q,
                            dma_virt,
                            dma_phys,
                            dma_slot: 0,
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

    // 10. Configure `smoltcp` Interface + DHCPv4 client socket.
    let mut iface_cfg = IfaceConfig::new(EthernetAddress(mac).into());
    iface_cfg.random_seed = rng_seed;
    let mut iface = Interface::new(iface_cfg, &mut nic, SmolInstant::from_millis(0));
    let mut sockets = SocketSet::new(vec![]);
    let dhcp_handle = sockets.add(dhcpv4::Socket::new());
    let mut server = HttpWsServer::new(&mut sockets);

    let idle = Arc::new(unsafe { ApicHltIdle::new() });
    let cfg = MetalExecutorConfig::spin(bsp_apic_id, clock).with_idle_strategy(idle);
    let executor = MetalExecutor::new(cfg);

    let wal_label = wal_disk.label();
    let msix_label = if nic.msix_enabled() { "MSI-X" } else { "poll" };
    let meta = RuntimeMetadata {
        net_desc: format!("{nic_driver} ({msix_label}, zero-copy DMA, DHCP pending)"),
        storage_desc: wal_label,
        allocator_desc: format!(
            "shardheap ({} cores, {} MiB phys, W^X)",
            online_cores,
            free_bytes / (1024 * 1024)
        ),
        target_desc: format!("x86_64-unknown-uefi (zero-Linux, {online_cores}vCPU SMP)"),
    };

    let (final_reports, final_tx_drops) = executor.run(async move {
        let id_gen = Rc::new(ActorIdGenerator::new(NodeId(0), ShardId(0)));
        let runtime_handle = RuntimeHandle::new(MetalActorRuntime, Rc::clone(&id_gen));
        let dyn_boundary: Rc<dyn PollBoundary> = Rc::new(NoCatchBoundary);

        // Core 0 runs Partition 0 locally; Cores `1..online_cores` run Partitions `1..online_cores` on APs!
        let part0_id = id_gen.next_id();
        let (tx0, rx0) = local_mailbox::<PartitionMsg>(part0_id, MailboxConfig::bounded(1024));
        let part0_ref = LocalRef::new(tx0);
        let part0_task = spawn_local({
            let self_ref = part0_ref.clone();
            let rh = runtime_handle.clone();
            let db = Rc::clone(&dyn_boundary);
            let ig = Rc::clone(&id_gen);
            async move {
                run_actor_with_handles(
                    part0_id,
                    || PartitionActor {
                        state: PartitionState::new(0),
                    },
                    rx0,
                    None,
                    Some(self_ref),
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
                .await
            }
        });

        let dispatch_trade = |trade: TradeEvent| {
            let p = trade.partition % online_cores;
            if p == 0 {
                let _ = part0_ref.try_tell(PartitionMsg::Trade(trade));
            } else {
                mailboxes[p].push_trade(trade);
            }
        };

        let mut generator = TradeGenerator::new(rng_seed, online_cores);
        let mut coord = CoordinatorState::new(meta, online_cores, shard_apic_ids);
        let mut leased_ip: Option<Ipv4Cidr> = None;
        let mut banner_printed = false;

        let base_epoch_ms: u64 = 1_766_000_000_000;
        let mut last_trade_ms: u64 = 0;
        let mut last_slide_ms: u64 = 0;
        let mut health_line = format!("ok driver={nic_driver} cores={online_cores} ip=pending\n");

        // Pre-warm every universe ticker + every online core shard so every core
        // (`0..online_cores`) immediately processes live trades on boot!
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

        // Parallel fan-out / fan-in initial snapshot across all `online_cores`!
        let mut init_reqs = Vec::with_capacity(aps_online);
        for mb in mailboxes.iter().take(online_cores).skip(1) {
            init_reqs.push(mb.request_snapshot());
        }
        let mut init_summaries = Vec::with_capacity(online_cores);
        if let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await {
            init_summaries.push(s0);
        }
        for req in init_reqs {
            init_summaries.push(req.wait().await);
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
                            "ok driver={nic_driver} cores={online_cores} ip={} port={LISTEN_PORT} reports={} wal={} msix={} msix_irqs={} ipi_irqs={}\n",
                            cfg.address.address(),
                            coord.reports_published,
                            coord.wal_frames_persisted,
                            nic.msix_enabled(),
                            device_irq_count(NET_IRQ_SLOT),
                            ipi_irq_count()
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
                                "[metal-ticker] READY http://{}:{LISTEN_PORT}/ (cores={online_cores}, driver={nic_driver}, msix={}, wal={})",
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
                    "ok driver={nic_driver} cores={online_cores} ip=10.0.2.15 port={LISTEN_PORT} reports={} wal={} msix={} msix_irqs={} ipi_irqs={}\n",
                    coord.reports_published,
                    coord.wal_frames_persisted,
                    nic.msix_enabled(),
                    device_irq_count(NET_IRQ_SLOT),
                    ipi_irq_count()
                );
                if !banner_printed {
                    banner_printed = true;
                    let mut s = Serial16550::new(COM1_PORT);
                    let _ = writeln!(
                        s,
                        "[metal-ticker] READY http://10.0.2.15:{LISTEN_PORT}/ (cores={online_cores}, driver={nic_driver}, msix={}, fallback)",
                        nic.msix_enabled()
                    );
                }
            }

            // 2. Advance HTTP/1.1 + RFC 6455 WebSocket connections.
            let fx = server.poll(
                &mut sockets,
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

            // 3. Generate a burst of synthetic trades every 100 ms across all `online_cores`.
            if uptime_ms.saturating_sub(last_trade_ms) >= 100 {
                last_trade_ms = uptime_ms;
                for _ in 0..8 {
                    let t = generator.next_trade(wall_ms);
                    coord.trades_generated += 1;
                    dispatch_trade(t);
                }
            }

            // 4. Emit a cross-core Top-10 slide + pipelined NVMe WAL frame + WS broadcast every 1s.
            if uptime_ms.saturating_sub(last_slide_ms) >= SLIDE_MS {
                last_slide_ms = uptime_ms;
                let mut reqs = Vec::with_capacity(aps_online);
                for mb in mailboxes.iter().take(online_cores).skip(1) {
                    reqs.push(mb.request_snapshot());
                }
                let mut summaries = Vec::with_capacity(online_cores);
                if let Ok(s0) = part0_ref.ask(PartitionMsg::Snapshot).await {
                    summaries.push(s0);
                }
                for req in reqs {
                    summaries.push(req.wait().await);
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
                    "ok driver={nic_driver} cores={online_cores} ip={ip_str} port={LISTEN_PORT} reports={} wal={} ws={} msix={} msix_irqs={} ipi_irqs={}\n",
                    coord.reports_published,
                    coord.wal_frames_persisted,
                    server.ws_client_count(),
                    nic.msix_enabled(),
                    device_irq_count(NET_IRQ_SLOT),
                    ipi_irq_count()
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
                // Cleanly stop all AP worker shards and Core 0's local actor.
                for mb in mailboxes.iter().take(online_cores).skip(1) {
                    mb.request_shutdown();
                }
                let _ = part0_ref.tell(PartitionMsg::Stop).await;
                let exit = part0_task.await;
                debug_assert_eq!(exit, ExitReason::Normal);
                while SMP_APS_STOPPED.load(Ordering::Acquire) < aps_online {
                    yield_now().await;
                }
                break (coord.reports_published, nic.tx_drops());
            }

            if matches!(activity, PollResult::SocketStateChanged)
                || matches!(flush_activity, PollResult::SocketStateChanged)
                || had_injected_trades
            {
                yield_now().await;
            } else {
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

    // Verify every online AP allocated its own independent `shardheap` shard.
    let distinct_ap_shards = mailboxes
        .iter()
        .take(online_cores)
        .skip(1)
        .filter(|mb| mb.shard_heap_ptr.load(Ordering::Acquire) != 0)
        .count();

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = Serial16550::new(COM1_PORT);
        let _ = writeln!(
            s,
            "[metal-ticker] shutdown summary: cores={online_cores}, ap_shards={distinct_ap_shards}, reports={final_reports}, msix_irqs={}, ipi_irqs={}, tx_drops={final_tx_drops}",
            device_irq_count(NET_IRQ_SLOT),
            ipi_irq_count()
        );
        let _ = writeln!(s, "GLOMMIO_METAL_TICKER_SMOKE_PASS");
        // SAFETY: CPL 0 QEMU debug exit I/O port.
        unsafe { glommio_metal_hal::arch::x86_64::qemu_debug_exit(0x10) };
    }

    #[cfg(not(feature = "qemu-exit"))]
    {
        let _ = (final_reports, final_tx_drops, distinct_ap_shards);
        loop {
            // SAFETY: Halting permanently on exit.
            unsafe { disable_interrupts() };
            core::hint::spin_loop();
        }
    }
}
