#![no_std]

//! Veltrix Native — Nexus 0.0.4 + Foundation 0.0.5 + Horizon 0.3.0
//! - Native kernel IPC endpoints (SEND / RECV / synchronous CALL / one-shot REPLY + cap transfer)
//! - Generation-hardened per-process Capability Table (CSpace) with strict monotonic attenuation
//! - F05 V-SHM shared memory objects, RO/RW capability-gated mapping, zero-copy transfer & crash cleanup
//! - F01 Capability-gated VirtIO Block syscalls
//! - F03/F04 Capability-gated external ELF64 spawn-from-SHM (page-scattered), process wait/kill & live telemetry
//! - F06 Capability-gated UART console input (`SYS_CONSOLE_READ`)
//! - Automatic process fault cleanup (endpoints, replies, services, SHM mappings/handles, CSpace)

extern crate alloc;

use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_abi::*;
use veltrix_exception::{irq_restore, irq_save, TrapFrame};
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_sched::{
    active_counts, arm_pid_reuse, block_current_locked, current_pid, current_tid, kill_process, poll_process_exit,
    proc_info, process_state, reap_dead, sleep_ticks, spawn_user_elf_pages, wake_thread,
    with_current_address_space, with_current_address_space_mut, with_process_address_space_mut,
    SpawnError,
};
use veltrix_uart;
use veltrix_virtio::{self, BlkError, SECTOR_SIZE};
use veltrix_vmm::{clean_dcache_range, is_user_range, PageFlags, USER_FB_BASE};

pub const MAX_CSPACES: usize = 64;
pub const MAX_CAPS_PER_PROC: usize = 64; // Handle 0 reserved; valid handles 1..63
pub const MAX_ENDPOINTS: usize = 64;
pub const EP_QUEUE_CAP: usize = 8;
pub const MAX_PENDING_REPLIES: usize = 128;
pub const MAX_SERVICES: usize = 48;

pub const MAX_SHM_OBJS: usize = 64;
pub const MAX_SHM_PAGES: usize = 2048; // Up to 8 MiB per SHM object (supports 1280x800x4 backbuffer + assets)
pub const MAX_SHM_MAPS: usize = 128;

pub static IPC_SENDS: AtomicU64 = AtomicU64::new(0);
pub static IPC_RECVS: AtomicU64 = AtomicU64::new(0);
pub static IPC_CALLS: AtomicU64 = AtomicU64::new(0);
pub static IPC_REPLIES: AtomicU64 = AtomicU64::new(0);
pub static CAP_DENIES: AtomicU64 = AtomicU64::new(0);
pub static SVC_REGISTERS: AtomicU64 = AtomicU64::new(0);
pub static SVC_LOOKUPS: AtomicU64 = AtomicU64::new(0);
pub static FAULT_CLEANUPS: AtomicU64 = AtomicU64::new(0);
pub static SHM_CREATED: AtomicU64 = AtomicU64::new(0);
pub static SHM_RECLAIMED: AtomicU64 = AtomicU64::new(0);
pub static EXT_PROCS_SPAWNED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelObject {
    Empty,
    Endpoint { id: usize, gen: u64 },
    Reply { slot: usize, gen: u64 },
    ServiceAuthority,
    Shm { id: usize, gen: u64 },
    BlockDev { id: usize, gen: u64 },
    NetDev { id: usize, gen: u64 },
    ProcAuthority,
    ConsoleAuthority,
    DisplayAuthority,
    PowerAuthority,
    AudioAuthority,
}

#[derive(Clone, Copy)]
struct CapEntry {
    obj: KernelObject,
    rights: u32,
}

impl CapEntry {
    const fn empty() -> Self {
        Self {
            obj: KernelObject::Empty,
            rights: 0,
        }
    }
}

struct CSpace {
    pid: u32,
    used: bool,
    caps: [CapEntry; MAX_CAPS_PER_PROC],
}

impl CSpace {
    const fn empty() -> Self {
        const E: CapEntry = CapEntry::empty();
        Self {
            pid: 0,
            used: false,
            caps: [E; MAX_CAPS_PER_PROC],
        }
    }

    fn alloc_cap(&mut self, obj: KernelObject, rights: u32) -> Option<u32> {
        for h in 1..MAX_CAPS_PER_PROC {
            if self.caps[h].obj == KernelObject::Empty {
                self.caps[h] = CapEntry { obj, rights };
                return Some(h as u32);
            }
        }
        None
    }

    fn get(&self, handle: u32) -> Option<CapEntry> {
        let h = handle as usize;
        if h == 0 || h >= MAX_CAPS_PER_PROC {
            return None;
        }
        let e = self.caps[h];
        if e.obj == KernelObject::Empty {
            None
        } else {
            Some(e)
        }
    }

    fn remove(&mut self, handle: u32) -> Option<CapEntry> {
        let h = handle as usize;
        if h == 0 || h >= MAX_CAPS_PER_PROC {
            return None;
        }
        let e = self.caps[h];
        if e.obj == KernelObject::Empty {
            return None;
        }
        self.caps[h] = CapEntry::empty();
        Some(e)
    }

    fn has_service_right(&self, right: u32) -> bool {
        for h in 1..MAX_CAPS_PER_PROC {
            if self.caps[h].obj == KernelObject::ServiceAuthority
                && (self.caps[h].rights & right) == right
            {
                return true;
            }
        }
        false
    }

    fn has_console_right(&self) -> bool {
        for h in 1..MAX_CAPS_PER_PROC {
            if self.caps[h].obj == KernelObject::ConsoleAuthority
                && (self.caps[h].rights & RIGHT_CONSOLE) == RIGHT_CONSOLE
            {
                return true;
            }
        }
        false
    }

    fn has_display_right(&self) -> bool {
        for h in 1..MAX_CAPS_PER_PROC {
            if self.caps[h].obj == KernelObject::DisplayAuthority
                && (self.caps[h].rights & RIGHT_DISPLAY) == RIGHT_DISPLAY
            {
                return true;
            }
        }
        false
    }

    fn has_power_right(&self) -> bool {
        for h in 1..MAX_CAPS_PER_PROC {
            match self.caps[h].obj {
                KernelObject::PowerAuthority if (self.caps[h].rights & RIGHT_POWER) == RIGHT_POWER => return true,
                KernelObject::DisplayAuthority if (self.caps[h].rights & RIGHT_DISPLAY) == RIGHT_DISPLAY => return true,
                KernelObject::ConsoleAuthority if (self.caps[h].rights & RIGHT_CONSOLE) == RIGHT_CONSOLE => return true,
                KernelObject::ProcAuthority if (self.caps[h].rights & RIGHT_PROC_MANAGE) == RIGHT_PROC_MANAGE => return true,
                _ => {}
            }
        }
        false
    }

    fn has_audio_right(&self) -> bool {
        for h in 1..MAX_CAPS_PER_PROC {
            if self.caps[h].obj == KernelObject::AudioAuthority
                && (self.caps[h].rights & RIGHT_AUDIO) == RIGHT_AUDIO
            {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Copy)]
struct QueuedMsg {
    msg: IpcMsg,
    transferred: Option<(KernelObject, u32)>,
    reply_slot: Option<(usize, u64)>,
}

impl QueuedMsg {
    const fn empty() -> Self {
        Self {
            msg: IpcMsg::empty(),
            transferred: None,
            reply_slot: None,
        }
    }
}

struct Endpoint {
    used: bool,
    alive: bool,
    gen: u64,
    owner_pid: u32,
    head: usize,
    tail: usize,
    count: usize,
    queue: [QueuedMsg; EP_QUEUE_CAP],
    wait_recv_tid: Option<u32>,
    wait_recv_pid: Option<u32>,
}

impl Endpoint {
    const fn empty() -> Self {
        const QM: QueuedMsg = QueuedMsg::empty();
        Self {
            used: false,
            alive: false,
            gen: 0,
            owner_pid: 0,
            head: 0,
            tail: 0,
            count: 0,
            queue: [QM; EP_QUEUE_CAP],
            wait_recv_tid: None,
            wait_recv_pid: None,
        }
    }

    #[inline]
    fn is_live_gen(&self, gen: u64) -> bool {
        self.used && self.alive && self.gen == gen
    }

    fn push(&mut self, qm: QueuedMsg) -> bool {
        if self.count >= EP_QUEUE_CAP {
            return false;
        }
        self.queue[self.tail] = qm;
        self.tail = (self.tail + 1) % EP_QUEUE_CAP;
        self.count += 1;
        true
    }

    fn pop(&mut self) -> Option<QueuedMsg> {
        if self.count == 0 {
            return None;
        }
        let qm = self.queue[self.head];
        self.head = (self.head + 1) % EP_QUEUE_CAP;
        self.count -= 1;
        Some(qm)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyState {
    Empty,
    Waiting,
    Done(i64),
}

struct PendingReply {
    state: ReplyState,
    gen: u64,
    caller_pid: u32,
    caller_tid: u32,
    server_pid: u32,
    reply_msg: IpcMsg,
    transferred: Option<(KernelObject, u32)>,
}

impl PendingReply {
    const fn empty() -> Self {
        Self {
            state: ReplyState::Empty,
            gen: 0,
            caller_pid: 0,
            caller_tid: 0,
            server_pid: 0,
            reply_msg: IpcMsg::empty(),
            transferred: None,
        }
    }
}

struct ServiceEntry {
    used: bool,
    name: [u8; 32],
    name_len: usize,
    ep_id: usize,
    ep_gen: u64,
    owner_pid: u32,
}

impl ServiceEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            name: [0; 32],
            name_len: 0,
            ep_id: 0,
            ep_gen: 0,
            owner_pid: 0,
        }
    }

    fn matches(&self, target: &[u8]) -> bool {
        self.used && self.name_len == target.len() && &self.name[..self.name_len] == target
    }
}

struct ShmObj {
    used: bool,
    gen: u64,
    size_bytes: usize,
    num_pages: usize,
    pages: Vec<usize>,
    handle_refs: u32,
    map_refs: u32,
}

impl ShmObj {
    const fn empty() -> Self {
        Self {
            used: false,
            gen: 0,
            size_bytes: 0,
            num_pages: 0,
            pages: Vec::new(),
            handle_refs: 0,
            map_refs: 0,
        }
    }

    fn matches(&self, gen: u64) -> bool {
        self.used && self.gen == gen
    }
}

#[derive(Clone, Copy)]
struct ShmMapping {
    used: bool,
    pid: u32,
    shm_id: usize,
    shm_gen: u64,
    va: usize,
    num_pages: usize,
    _writable: bool,
}

impl ShmMapping {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: 0,
            shm_id: 0,
            shm_gen: 0,
            va: 0,
            num_pages: 0,
            _writable: false,
        }
    }
}

struct NexusState {
    cspaces: [CSpace; MAX_CSPACES],
    endpoints: [Endpoint; MAX_ENDPOINTS],
    replies: [PendingReply; MAX_PENDING_REPLIES],
    services: [ServiceEntry; MAX_SERVICES],
    shms: [ShmObj; MAX_SHM_OBJS],
    shm_maps: [ShmMapping; MAX_SHM_MAPS],
    next_gen: u64,
    version_info: VersionInfo,
}

impl NexusState {
    const fn new() -> Self {
        const CS: CSpace = CSpace::empty();
        const EP: Endpoint = Endpoint::empty();
        const PR: PendingReply = PendingReply::empty();
        const SV: ServiceEntry = ServiceEntry::empty();
        const SM: ShmMapping = ShmMapping::empty();
        Self {
            cspaces: [CS; MAX_CSPACES],
            endpoints: [EP; MAX_ENDPOINTS],
            replies: [PR; MAX_PENDING_REPLIES],
            services: [SV; MAX_SERVICES],
            shms: [const { ShmObj::empty() }; MAX_SHM_OBJS],
            shm_maps: [SM; MAX_SHM_MAPS],
            next_gen: 1,
            version_info: VersionInfo::empty(),
        }
    }

    /// Monotonic non-wrapping 64-bit generation counter (starts at 1; refuses allocation on u64::MAX
    /// rather than ever wrapping back to a previously issued generation).
    fn alloc_gen(&mut self) -> Option<u64> {
        let g = self.next_gen;
        self.next_gen = self.next_gen.checked_add(1)?;
        Some(g)
    }

    fn get_or_create_cspace(&mut self, pid: u32) -> Option<&mut CSpace> {
        for i in 0..MAX_CSPACES {
            if self.cspaces[i].used && self.cspaces[i].pid == pid {
                return Some(&mut self.cspaces[i]);
            }
        }
        for i in 0..MAX_CSPACES {
            if !self.cspaces[i].used {
                self.cspaces[i] = CSpace::empty();
                self.cspaces[i].used = true;
                self.cspaces[i].pid = pid;
                return Some(&mut self.cspaces[i]);
            }
        }
        None
    }

    fn find_cspace(&self, pid: u32) -> Option<usize> {
        for i in 0..MAX_CSPACES {
            if self.cspaces[i].used && self.cspaces[i].pid == pid {
                return Some(i);
            }
        }
        None
    }

    fn inc_obj_ref(&mut self, obj: KernelObject) {
        if let KernelObject::Shm { id, gen } = obj {
            if id < MAX_SHM_OBJS && self.shms[id].matches(gen) {
                self.shms[id].handle_refs = self.shms[id].handle_refs.saturating_add(1);
            }
        }
    }

    fn dec_obj_ref(&mut self, obj: KernelObject) {
        if let KernelObject::Shm { id, gen } = obj {
            if id < MAX_SHM_OBJS && self.shms[id].matches(gen) {
                self.shms[id].handle_refs = self.shms[id].handle_refs.saturating_sub(1);
                self.try_reclaim_shm(id);
            }
        }
    }

    fn try_reclaim_shm(&mut self, id: usize) {
        if id >= MAX_SHM_OBJS {
            return;
        }
        if self.shms[id].used && self.shms[id].handle_refs == 0 && self.shms[id].map_refs == 0 {
            let pages = core::mem::take(&mut self.shms[id].pages);
            for pa in pages {
                if pa != 0 {
                    let _ = PhysAllocator::free(pa);
                }
            }
            self.shms[id].used = false;
            self.shms[id].size_bytes = 0;
            self.shms[id].num_pages = 0;
            SHM_RECLAIMED.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn shm_stats(&self) -> (u32, u32) {
        let mut objs = 0u32;
        let mut pages = 0u32;
        for i in 0..MAX_SHM_OBJS {
            if self.shms[i].used {
                objs += 1;
                pages += self.shms[i].num_pages as u32;
            }
        }
        (objs, pages)
    }

    fn live_resource_counts(&self) -> (u32, u32, u32, u32) {
        let mut caps = 0u32;
        for cs in &self.cspaces {
            if !cs.used {
                continue;
            }
            for slot in 1..MAX_CAPS_PER_PROC {
                if cs.caps[slot].obj != KernelObject::Empty {
                    caps += 1;
                }
            }
        }
        let endpoints = self.endpoints.iter().filter(|ep| ep.used && ep.alive).count() as u32;
        let replies = self
            .replies
            .iter()
            .filter(|reply| reply.state != ReplyState::Empty)
            .count() as u32;
        let shm = self.shms.iter().filter(|obj| obj.used).count() as u32;
        (caps, endpoints, replies, shm)
    }
}

static mut NEXUS: NexusState = NexusState::new();

fn copy_fixed_str<const N: usize>(dst: &mut [u8; N], src: &str) {
    *dst = [0; N];
    let b = src.as_bytes();
    let n = b.len().min(N - 1);
    dst[..n].copy_from_slice(&b[..n]);
}

#[inline(never)]
pub fn init() {
    let daif = irq_save();
    unsafe {
        // Reset NEXUS strictly in-place so we NEVER allocate a ~72 KiB NexusState temporary on the EL1/UEFI stack!
        let nx = &mut *addr_of_mut!(NEXUS);
        for i in 0..MAX_CSPACES {
            nx.cspaces[i] = CSpace::empty();
        }
        for i in 0..MAX_ENDPOINTS {
            nx.endpoints[i] = Endpoint::empty();
        }
        for i in 0..MAX_PENDING_REPLIES {
            nx.replies[i] = PendingReply::empty();
        }
        for i in 0..MAX_SERVICES {
            nx.services[i] = ServiceEntry::empty();
        }
        for i in 0..MAX_SHM_OBJS {
            let old = core::mem::take(&mut nx.shms[i].pages);
            drop(old);
            nx.shms[i].used = false;
            nx.shms[i].gen = 0;
            nx.shms[i].size_bytes = 0;
            nx.shms[i].num_pages = 0;
            nx.shms[i].handle_refs = 0;
            nx.shms[i].map_refs = 0;
        }
        for i in 0..MAX_SHM_MAPS {
            nx.shm_maps[i] = ShmMapping::empty();
        }
        nx.next_gen = 1;
        nx.version_info = VersionInfo::empty();
        copy_fixed_str(&mut nx.version_info.version, "0.0.5");
        copy_fixed_str(&mut nx.version_info.codename, "Foundation");
        copy_fixed_str(&mut nx.version_info.arch, "aarch64");
    }
    veltrix_uart::print("[nexus] IPC + Capabilities + V-SHM + ServiceRegistry initialized\r\n");
    irq_restore(daif);
}

pub fn set_version_info(version: &str, codename: &str) {
    let daif = irq_save();
    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        copy_fixed_str(&mut nx.version_info.version, version);
        copy_fixed_str(&mut nx.version_info.codename, codename);
    }
    irq_restore(daif);
}

pub fn shm_live_counts() -> (u32, u32) {
    let daif = irq_save();
    let res = unsafe { (*addr_of!(NEXUS)).shm_stats() };
    irq_restore(daif);
    res
}

/// Grant a process a `ServiceAuthority` capability with specified rights (least privilege).
pub fn grant_service_authority(pid: u32, rights: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::ServiceAuthority, rights))
    };
    irq_restore(daif);
    res
}

/// Grant a process a `BlockDev` capability for VirtIO block device `dev_id`.
pub fn grant_block_device(pid: u32, dev_id: usize, rights: u32) -> Option<u32> {
    let info = veltrix_virtio::device_info(dev_id)?;
    let eff_rights = if info.read_only {
        rights & !RIGHT_BLK_WRITE
    } else {
        rights
    };
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::BlockDev { id: dev_id, gen: 1 }, eff_rights))
    };
    irq_restore(daif);
    res
}

/// Grant a process a `ProcAuthority` capability (held by `v_init`).
pub fn grant_proc_authority(pid: u32, rights: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::ProcAuthority, rights))
    };
    irq_restore(daif);
    res
}

/// Grant a process `ConsoleAuthority` for interactive UART reading (`v_shell`).
pub fn grant_console_authority(pid: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::ConsoleAuthority, RIGHT_CONSOLE | RIGHT_GRANT))
    };
    irq_restore(daif);
    res
}

/// Grant a process `DisplayAuthority` for framebuffer mapping, VirtIO input polling, and GUI TTY control.
pub fn grant_display_authority(pid: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::DisplayAuthority, RIGHT_DISPLAY))
    };
    irq_restore(daif);
    res
}

/// Grant a process `PowerAuthority` for PSCI shutdown/reboot.
pub fn grant_power_authority(pid: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::PowerAuthority, RIGHT_POWER))
    };
    irq_restore(daif);
    res
}

/// Grant a process `AudioAuthority` for VirtIO-Sound PCM I/O.
pub fn grant_audio_authority(pid: u32) -> Option<u32> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::AudioAuthority, RIGHT_AUDIO))
    };
    irq_restore(daif);
    res
}

/// Grant a process a `NetDev` capability for VirtIO network device `dev_id`.
pub fn grant_net_device(pid: u32, dev_id: usize, rights: u32) -> Option<u32> {
    if dev_id != 0 || !veltrix_virtio::net::is_present() {
        return None;
    }
    let eff = rights & (RIGHT_NET_RX | RIGHT_NET_TX);
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        nx.get_or_create_cspace(pid)
            .and_then(|cs| cs.alloc_cap(KernelObject::NetDev { id: dev_id, gen: 1 }, eff))
    };
    irq_restore(daif);
    res
}

/// Automatic fault & exit cleanup hook registered with `veltrix-sched`.
/// Tears down endpoints, replies, services, SHM mappings & SHM handle refs, and CSpace.
pub fn on_process_terminate(dead_pid: u32, faulted: bool) {
    // Step 0: Collect SHM mappings belonging to dead_pid and unmap them BEFORE AddressSpace::destroy().
    let mut unmap_list: [(usize, usize, usize, u64); MAX_SHM_MAPS] = [(0, 0, 0, 0); MAX_SHM_MAPS];
    let mut unmap_count = 0usize;

    let daif = irq_save();
    let mut wake_list = [0u32; MAX_PENDING_REPLIES + MAX_ENDPOINTS];
    let mut wake_count = 0usize;

    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);

        // 1. Record & remove SHM mappings owned by dead_pid.
        for i in 0..MAX_SHM_MAPS {
            if nx.shm_maps[i].used && nx.shm_maps[i].pid == dead_pid {
                let m = nx.shm_maps[i];
                if unmap_count < unmap_list.len() {
                    unmap_list[unmap_count] = (m.va, m.num_pages, m.shm_id, m.shm_gen);
                    unmap_count += 1;
                }
                nx.shm_maps[i] = ShmMapping::empty();
            }
        }
    }
    irq_restore(daif);

    // Perform page-table unmapping outside NEXUS lock (safe against nested locks).
    if unmap_count > 0 {
        let _ = with_process_address_space_mut(dead_pid, |sp| {
            for i in 0..unmap_count {
                let (va, npages, _, _) = unmap_list[i];
                for p in 0..npages {
                    let _ = sp.unmap_user_page(va + p * PAGE_SIZE);
                }
            }
        });
    }

    let daif2 = irq_save();
    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);

        // Decrement map_refs for unmapped SHMs (strict generation match).
        for i in 0..unmap_count {
            let (_, _, shm_id, shm_gen) = unmap_list[i];
            if shm_id < MAX_SHM_OBJS && nx.shms[shm_id].matches(shm_gen) {
                nx.shms[shm_id].map_refs = nx.shms[shm_id].map_refs.saturating_sub(1);
                nx.try_reclaim_shm(shm_id);
            }
        }

        // 2. Mark all endpoints owned by dead_pid as dead & collect waiting receivers;
        //    also detach dead_pid if it was waiting to receive on another endpoint.
        for ep_id in 0..MAX_ENDPOINTS {
            if nx.endpoints[ep_id].used && nx.endpoints[ep_id].owner_pid == dead_pid {
                nx.endpoints[ep_id].alive = false;
                nx.endpoints[ep_id].wait_recv_pid = None;
                if let Some(rtid) = nx.endpoints[ep_id].wait_recv_tid.take() {
                    if wake_count < wake_list.len() {
                        wake_list[wake_count] = rtid;
                        wake_count += 1;
                    }
                }
                while let Some(qm) = nx.endpoints[ep_id].pop() {
                    if let Some((obj, _)) = qm.transferred {
                        nx.dec_obj_ref(obj);
                    }
                    if let Some((slot, gen)) = qm.reply_slot {
                        if nx.replies[slot].state == ReplyState::Waiting
                            && nx.replies[slot].gen == gen
                        {
                            nx.replies[slot].state = ReplyState::Done(E_PIPE);
                            if wake_count < wake_list.len() {
                                wake_list[wake_count] = nx.replies[slot].caller_tid;
                                wake_count += 1;
                            }
                        }
                    }
                }
                nx.endpoints[ep_id].used = false;
            } else if nx.endpoints[ep_id].used
                && nx.endpoints[ep_id].wait_recv_pid == Some(dead_pid)
            {
                nx.endpoints[ep_id].wait_recv_tid = None;
                nx.endpoints[ep_id].wait_recv_pid = None;
            }
        }

        // 3. Wake callers whose pending reply was held by dead_pid (e.g., server crashed mid-request),
        //    and reclaim any PendingReply slots whose caller was dead_pid (also releasing transferred SHM refs!).
        for slot in 0..MAX_PENDING_REPLIES {
            if nx.replies[slot].state != ReplyState::Empty
                && nx.replies[slot].caller_pid == dead_pid
            {
                if let Some((obj, _)) = nx.replies[slot].transferred.take() {
                    nx.dec_obj_ref(obj);
                }
                nx.replies[slot] = PendingReply::empty();
            } else if nx.replies[slot].state == ReplyState::Waiting
                && nx.replies[slot].server_pid == dead_pid
            {
                if let Some((obj, _)) = nx.replies[slot].transferred.take() {
                    nx.dec_obj_ref(obj);
                }
                nx.replies[slot].state = ReplyState::Done(E_PIPE);
                if wake_count < wake_list.len() {
                    wake_list[wake_count] = nx.replies[slot].caller_tid;
                    wake_count += 1;
                }
            }
        }

        // 4. Unregister all services owned by dead_pid.
        for i in 0..MAX_SERVICES {
            if nx.services[i].used && nx.services[i].owner_pid == dead_pid {
                nx.services[i] = ServiceEntry::empty();
            }
        }

        // 5. Release all capability refs in dead_pid's CSpace and destroy CSpace.
        if let Some(ci) = nx.find_cspace(dead_pid) {
            if nx.cspaces[ci].has_display_right() {
                veltrix_uart::tty_set_enabled(false);
            }
            for h in 1..MAX_CAPS_PER_PROC {
                let obj = nx.cspaces[ci].caps[h].obj;
                if obj != KernelObject::Empty {
                    nx.cspaces[ci].caps[h] = CapEntry::empty();
                    nx.dec_obj_ref(obj);
                }
            }
            nx.cspaces[ci] = CSpace::empty();
        }
    }

    if faulted {
        FAULT_CLEANUPS.fetch_add(1, Ordering::Relaxed);
    }

    irq_restore(daif2);

    for i in 0..wake_count {
        let _ = wake_thread(wake_list[i], E_PIPE);
    }
}

/// Extended syscall handler plugged into `veltrix_syscall::set_ext_handler`.
pub fn handle_syscall(nr: u64, frame: &mut TrapFrame) -> Option<i64> {
    let res = match nr {
        SYS_CONSOLE_READ => {
            sys_console_read(frame.x[0] as usize, frame.x[1] as usize, frame.x[2] != 0)
        }
        SYS_EP_CREATE => sys_ep_create(),
        SYS_IPC_SEND => sys_ipc_send(frame.x[0] as u32, frame.x[1] as usize),
        SYS_IPC_RECV => sys_ipc_recv(frame.x[0] as u32, frame.x[1] as usize),
        SYS_IPC_TRY_RECV => sys_ipc_try_recv(frame.x[0] as u32, frame.x[1] as usize),
        SYS_IPC_CALL => {
            sys_ipc_call(frame.x[0] as u32, frame.x[1] as usize, frame.x[2] as usize)
        }
        SYS_IPC_REPLY => sys_ipc_reply(frame.x[0] as u32, frame.x[1] as usize),
        SYS_CAP_DERIVE => sys_cap_derive(frame.x[0] as u32, frame.x[1] as u32),
        SYS_CAP_CLOSE => sys_cap_close(frame.x[0] as u32),
        SYS_SVC_REGISTER => {
            sys_svc_register(frame.x[0] as usize, frame.x[1] as usize, frame.x[2] as u32)
        }
        SYS_SVC_LOOKUP => sys_svc_lookup(frame.x[0] as usize, frame.x[1] as usize),
        SYS_SHM_CREATE => sys_shm_create(frame.x[0] as usize),
        SYS_SHM_MAP => sys_shm_map(frame.x[0] as u32, frame.x[1] as usize, frame.x[2] as u32),
        SYS_SHM_UNMAP => sys_shm_unmap(frame.x[0] as usize),
        SYS_SHM_INFO => sys_shm_info(frame.x[0] as u32, frame.x[1] as usize),
        SYS_BLK_INFO => sys_blk_info(frame.x[0] as u32, frame.x[1] as usize),
        SYS_BLK_READ => sys_blk_io(
            false,
            frame.x[0] as u32,
            frame.x[1],
            frame.x[2] as usize,
            frame.x[3] as usize,
        ),
        SYS_BLK_WRITE => sys_blk_io(
            true,
            frame.x[0] as u32,
            frame.x[1],
            frame.x[2] as usize,
            frame.x[3] as usize,
        ),
        SYS_BLK_FLUSH => sys_blk_flush(frame.x[0] as u32),
        SYS_PROC_SPAWN_SHM => sys_proc_spawn_shm(
            frame.x[0] as u32,
            frame.x[1] as usize,
            frame.x[2] as usize,
            frame.x[3] as u32,
            frame.x[4] as usize,
            frame.x[5],
        ),
        SYS_PROC_WAIT => sys_proc_wait(frame.x[0] as u32, frame.x[1] as u32, frame.x[2] != 0),
        SYS_PROC_KILL => sys_proc_kill(frame.x[0] as u32, frame.x[1] as u32),
        SYS_SYSINFO => sys_sysinfo(frame.x[0], frame.x[1] as usize, frame.x[2] as usize),
        SYS_NET_INFO => sys_net_info(frame.x[0] as u32, frame.x[1] as usize),
        SYS_NET_TX => sys_net_tx(frame.x[0] as u32, frame.x[1] as usize, frame.x[2] as usize),
        SYS_NET_RX => sys_net_rx(frame.x[0] as u32, frame.x[1] as usize, frame.x[2] as usize),
        SYS_NET_RESET => sys_net_reset(frame.x[0] as u32),
        SYS_GETRANDOM => sys_getrandom(frame.x[0] as usize, frame.x[1] as usize, frame.x[2]),
        SYS_ANON_MAP => sys_anon_map(frame.x[0] as usize),
        SYS_ANON_UNMAP => sys_anon_unmap(frame.x[0] as usize, frame.x[1] as usize),
        SYS_RNG_INFO => sys_rng_info(frame.x[0] as usize),
        SYS_FB_INFO => sys_fb_info(frame.x[0] as usize),
        SYS_FB_MAP => sys_fb_map(),
        SYS_FB_FLUSH => sys_fb_flush(
            frame.x[0] as u32,
            frame.x[1] as u32,
            frame.x[2] as u32,
            frame.x[3] as u32,
        ),
        SYS_INPUT_POLL => sys_input_poll(frame.x[0] as usize, frame.x[1] as usize),
        SYS_RTC_READ => sys_rtc_read(),
        SYS_POWER => sys_power(frame.x[0]),
        SYS_TTY_CTL => sys_tty_ctl(frame.x[0], frame.x[1] as usize, frame.x[2] as usize),
        SYS_AUDIO_INFO => sys_audio_info(frame.x[0] as usize),
        SYS_AUDIO_CTL => sys_audio_ctl(frame.x[0]),
        SYS_AUDIO_WRITE => sys_audio_write(frame.x[0] as usize, frame.x[1] as usize),
        SYS_AUDIO_READ => sys_audio_read(frame.x[0] as usize, frame.x[1] as usize),
        SYS_PID_REUSE => arm_pid_reuse(frame.x[0] as u32),
        _ => return None,
    };
    Some(res)
}

fn copy_struct_from_user<T: Copy>(ptr: usize) -> Result<T, i64> {
    let mut raw = [0u8; 256];
    let sz = size_of::<T>();
    if sz > raw.len() {
        return Err(E_INVAL);
    }
    let ok = with_current_address_space(|sp| sp.copy_from_user(ptr, &mut raw[..sz]));
    match ok {
        Some(Ok(())) => Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const T) }),
        _ => Err(E_FAULT),
    }
}

fn validate_msg_out_ptr(ptr: usize) -> Result<(), i64> {
    let ok = with_current_address_space(|sp| sp.is_user_range_writable(ptr, size_of::<IpcMsg>()));
    if ok == Some(true) {
        Ok(())
    } else {
        Err(E_FAULT)
    }
}

fn copy_struct_to_user<T: Copy>(ptr: usize, val: &T) -> Result<(), i64> {
    let raw = unsafe { core::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>()) };
    let ok = with_current_address_space(|sp| sp.copy_to_user(ptr, raw));
    match ok {
        Some(Ok(())) => Ok(()),
        _ => Err(E_FAULT),
    }
}

fn copy_name_from_user(ptr: usize, len: usize, out: &mut [u8; 32]) -> Result<usize, i64> {
    if len == 0 || len > 32 {
        return Err(E_INVAL);
    }
    let ok = with_current_address_space(|sp| sp.copy_from_user(ptr, &mut out[..len]));
    match ok {
        Some(Ok(())) => Ok(len),
        _ => Err(E_FAULT),
    }
}

// ---- Console input syscall (F06) ----

fn sys_console_read(buf_ptr: usize, max_len: usize, blocking: bool) -> i64 {
    if max_len == 0 || max_len > 256 {
        return E_INVAL;
    }
    let pid = current_pid();
    let allowed = {
        let daif = irq_save();
        let ok = unsafe {
            let nx = &*addr_of!(NEXUS);
            nx.find_cspace(pid)
                .map(|ci| nx.cspaces[ci].has_console_right())
                .unwrap_or(false)
        };
        irq_restore(daif);
        ok
    };
    if !allowed {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    // Pre-validate writable user buffer before blocking on UART RX.
    if with_current_address_space(|sp| sp.is_user_range_writable(buf_ptr, max_len)) != Some(true) {
        return E_FAULT;
    }

    let mut kbuf = [0u8; 256];
    let mut n = 0usize;
    loop {
        while n < max_len {
            if let Some(b) = veltrix_uart::try_read_byte() {
                kbuf[n] = b;
                n += 1;
                if b == b'\n' || b == b'\r' {
                    break;
                }
            } else {
                break;
            }
        }
        if n > 0 {
            break;
        }
        if !blocking {
            return E_AGAIN;
        }
        sleep_ticks(1);
    }
    let ok = with_current_address_space(|sp| sp.copy_to_user(buf_ptr, &kbuf[..n]));
    match ok {
        Some(Ok(())) => n as i64,
        _ => E_FAULT,
    }
}

// ---- Nexus 0.0.4 IPC & Capabilities (generation-hardened) ----

fn sys_ep_create() -> i64 {
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let mut ep_slot = None;
        for i in 0..MAX_ENDPOINTS {
            if !nx.endpoints[i].used {
                let Some(ep_gen) = nx.alloc_gen() else {
                    irq_restore(daif);
                    return E_NOMEM;
                };
                nx.endpoints[i] = Endpoint::empty();
                nx.endpoints[i].used = true;
                nx.endpoints[i].alive = true;
                nx.endpoints[i].gen = ep_gen;
                nx.endpoints[i].owner_pid = pid;
                ep_slot = Some((i, ep_gen));
                break;
            }
        }
        let Some((ep_id, ep_gen)) = ep_slot else {
            irq_restore(daif);
            return E_NOMEM;
        };
        let Some(cs) = nx.get_or_create_cspace(pid) else {
            nx.endpoints[ep_id] = Endpoint::empty();
            irq_restore(daif);
            return E_NOMEM;
        };
        match cs.alloc_cap(
            KernelObject::Endpoint {
                id: ep_id,
                gen: ep_gen,
            },
            RIGHT_SEND | RIGHT_RECV | RIGHT_GRANT,
        ) {
            Some(h) => h as i64,
            None => {
                nx.endpoints[ep_id] = Endpoint::empty();
                E_NOMEM
            }
        }
    };
    irq_restore(daif);
    res
}

fn sys_cap_derive(src_cap: u32, new_rights: u32) -> i64 {
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let Some(entry) = nx.cspaces[ci].get(src_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        // One-shot Reply capabilities cannot be duplicated via cap_derive.
        if matches!(entry.obj, KernelObject::Reply { .. }) {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        // Strict monotonic attenuation: cannot amplify rights!
        if (new_rights & !entry.rights) != 0 {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        match nx.cspaces[ci].alloc_cap(entry.obj, new_rights) {
            Some(h) => {
                nx.inc_obj_ref(entry.obj);
                h as i64
            }
            None => E_NOMEM,
        }
    };
    irq_restore(daif);
    res
}

fn sys_cap_close(cap: u32) -> i64 {
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        if let Some(ci) = nx.find_cspace(pid) {
            if let Some(entry) = nx.cspaces[ci].remove(cap) {
                nx.dec_obj_ref(entry.obj);
                E_OK
            } else {
                E_BADCAP
            }
        } else {
            E_BADCAP
        }
    };
    irq_restore(daif);
    res
}

fn extract_transfer_cap(
    nx: &mut NexusState,
    pid: u32,
    cap: u32,
) -> Result<Option<(KernelObject, u32)>, i64> {
    if cap == CAP_NONE {
        return Ok(None);
    }
    let Some(ci) = nx.find_cspace(pid) else {
        return Err(E_BADCAP);
    };
    let Some(entry) = nx.cspaces[ci].get(cap) else {
        return Err(E_BADCAP);
    };
    // One-shot Reply capabilities are never transferable across processes.
    if matches!(entry.obj, KernelObject::Reply { .. }) {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return Err(E_PERM);
    }
    if (entry.rights & RIGHT_GRANT) == 0 {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return Err(E_PERM);
    }
    // Reject transferring capabilities referencing dead/stale Endpoints or SHM objects.
    match entry.obj {
        KernelObject::Endpoint { id, gen } => {
            if id >= MAX_ENDPOINTS || !nx.endpoints[id].is_live_gen(gen) {
                return Err(E_PIPE);
            }
        }
        KernelObject::Shm { id, gen } => {
            if id >= MAX_SHM_OBJS || !nx.shms[id].matches(gen) {
                return Err(E_BADCAP);
            }
        }
        _ => {}
    }
    nx.inc_obj_ref(entry.obj);
    Ok(Some((entry.obj, entry.rights)))
}

fn sys_ipc_send(ep_cap: u32, msg_ptr: usize) -> i64 {
    let mut msg: IpcMsg = match copy_struct_from_user(msg_ptr) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let pid = current_pid();
    let tid = current_tid();
    msg.sender_pid = pid;
    msg.sender_tid = tid;

    let daif = irq_save();
    let wake_tid;
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let Some(entry) = nx.cspaces[ci].get(ep_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let KernelObject::Endpoint {
            id: ep_id,
            gen: ep_gen,
        } = entry.obj
        else {
            irq_restore(daif);
            return E_BADCAP;
        };
        if (entry.rights & RIGHT_SEND) == 0 {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        if !nx.endpoints[ep_id].is_live_gen(ep_gen) {
            irq_restore(daif);
            return E_PIPE;
        }
        let transferred = match extract_transfer_cap(nx, pid, msg.cap) {
            Ok(t) => t,
            Err(e) => {
                irq_restore(daif);
                return e;
            }
        };
        let qm = QueuedMsg {
            msg,
            transferred,
            reply_slot: None,
        };
        if !nx.endpoints[ep_id].push(qm) {
            if let Some((obj, _)) = transferred {
                nx.dec_obj_ref(obj);
            }
            irq_restore(daif);
            return E_AGAIN;
        }
        nx.endpoints[ep_id].wait_recv_pid = None;
        wake_tid = nx.endpoints[ep_id].wait_recv_tid.take();
        IPC_SENDS.fetch_add(1, Ordering::Relaxed);
        E_OK
    };
    irq_restore(daif);

    if let Some(rtid) = wake_tid {
        let _ = wake_thread(rtid, E_OK);
    }
    res
}

fn sys_ipc_recv(ep_cap: u32, out_ptr: usize) -> i64 {
    // Validate user output buffer BEFORE popping any message or minting caps so
    // an invalid out_ptr never drops a queued message, leaks caps, or hangs a caller.
    if let Err(e) = validate_msg_out_ptr(out_ptr) {
        return e;
    }
    let pid = current_pid();
    let tid = current_tid();

    loop {
        let daif = irq_save();
        let outcome = unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            let Some(ci) = nx.find_cspace(pid) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let Some(entry) = nx.cspaces[ci].get(ep_cap) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let KernelObject::Endpoint {
                id: ep_id,
                gen: ep_gen,
            } = entry.obj
            else {
                irq_restore(daif);
                return E_BADCAP;
            };
            if (entry.rights & RIGHT_RECV) == 0 {
                CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                irq_restore(daif);
                return E_PERM;
            }
            if !nx.endpoints[ep_id].is_live_gen(ep_gen) {
                irq_restore(daif);
                return E_PIPE;
            }
            if let Some(mut qm) = nx.endpoints[ep_id].pop() {
                if let Some((obj, rights)) = qm.transferred {
                    if let Some(h) = nx.cspaces[ci].alloc_cap(obj, rights) {
                        qm.msg.cap = h;
                    } else {
                        nx.dec_obj_ref(obj);
                        qm.msg.cap = CAP_NONE;
                    }
                } else {
                    qm.msg.cap = CAP_NONE;
                }
                let reply_handle = if let Some((slot, gen)) = qm.reply_slot {
                    match nx.cspaces[ci].alloc_cap(KernelObject::Reply { slot, gen }, RIGHT_SEND) {
                        Some(h) => h as i64,
                        None => {
                            if nx.replies[slot].state == ReplyState::Waiting
                                && nx.replies[slot].gen == gen
                            {
                                nx.replies[slot].state = ReplyState::Done(E_NOMEM);
                                let ctid = nx.replies[slot].caller_tid;
                                irq_restore(daif);
                                let _ = wake_thread(ctid, E_NOMEM);
                                return E_NOMEM;
                            }
                            0
                        }
                    }
                } else {
                    0
                };
                IPC_RECVS.fetch_add(1, Ordering::Relaxed);
                Some((qm.msg, reply_handle))
            } else {
                nx.endpoints[ep_id].wait_recv_tid = Some(tid);
                nx.endpoints[ep_id].wait_recv_pid = Some(pid);
                None
            }
        };
        if let Some((msg, reply_handle)) = outcome {
            irq_restore(daif);
            if let Err(e) = copy_struct_to_user(out_ptr, &msg) {
                // Address space changed while waiting: roll back minted caps and wake blocked caller.
                let mut wake_caller = None;
                let daif_rb = irq_save();
                unsafe {
                    let nx = &mut *addr_of_mut!(NEXUS);
                    if let Some(ci) = nx.find_cspace(pid) {
                        if msg.cap != CAP_NONE {
                            if let Some(ent) = nx.cspaces[ci].remove(msg.cap) {
                                nx.dec_obj_ref(ent.obj);
                            }
                        }
                        if reply_handle > 0 {
                            if let Some(ent) = nx.cspaces[ci].remove(reply_handle as u32) {
                                if let KernelObject::Reply { slot, gen } = ent.obj {
                                    if nx.replies[slot].state == ReplyState::Waiting
                                        && nx.replies[slot].gen == gen
                                    {
                                        nx.replies[slot].state = ReplyState::Done(E_PIPE);
                                        wake_caller = Some(nx.replies[slot].caller_tid);
                                    }
                                }
                            }
                        }
                    }
                }
                irq_restore(daif_rb);
                if let Some(ctid) = wake_caller {
                    let _ = wake_thread(ctid, E_PIPE);
                }
                return e;
            }
            return reply_handle;
        }
        let wake_res = block_current_locked(daif);
        if wake_res == E_PIPE {
            return E_PIPE;
        }
    }
}

/// Non-blocking IPC receive (`SYS_IPC_TRY_RECV`): immediately returns `E_AGAIN` if no message is
/// queued on the endpoint. Allows event-driven EL0 services (e.g., `svc_net`) to service multiple
/// clients and poll hardware queues concurrently without blocking the whole daemon.
fn sys_ipc_try_recv(ep_cap: u32, out_ptr: usize) -> i64 {
    if let Err(e) = validate_msg_out_ptr(out_ptr) {
        return e;
    }
    let pid = current_pid();
    let daif = irq_save();
    let outcome = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let Some(entry) = nx.cspaces[ci].get(ep_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let KernelObject::Endpoint {
            id: ep_id,
            gen: ep_gen,
        } = entry.obj
        else {
            irq_restore(daif);
            return E_BADCAP;
        };
        if (entry.rights & RIGHT_RECV) == 0 {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        if !nx.endpoints[ep_id].is_live_gen(ep_gen) {
            irq_restore(daif);
            return E_PIPE;
        }
        if let Some(mut qm) = nx.endpoints[ep_id].pop() {
            if let Some((obj, rights)) = qm.transferred {
                if let Some(h) = nx.cspaces[ci].alloc_cap(obj, rights) {
                    qm.msg.cap = h;
                } else {
                    nx.dec_obj_ref(obj);
                    qm.msg.cap = CAP_NONE;
                }
            } else {
                qm.msg.cap = CAP_NONE;
            }
            let reply_handle = if let Some((slot, gen)) = qm.reply_slot {
                match nx.cspaces[ci].alloc_cap(KernelObject::Reply { slot, gen }, RIGHT_SEND) {
                    Some(h) => h as i64,
                    None => {
                        if nx.replies[slot].state == ReplyState::Waiting
                            && nx.replies[slot].gen == gen
                        {
                            nx.replies[slot].state = ReplyState::Done(E_NOMEM);
                            let ctid = nx.replies[slot].caller_tid;
                            irq_restore(daif);
                            let _ = wake_thread(ctid, E_NOMEM);
                            return E_NOMEM;
                        }
                        0
                    }
                }
            } else {
                0
            };
            IPC_RECVS.fetch_add(1, Ordering::Relaxed);
            Some((qm.msg, reply_handle))
        } else {
            None
        }
    };
    irq_restore(daif);
    let Some((msg, reply_handle)) = outcome else {
        return E_AGAIN;
    };
    if let Err(e) = copy_struct_to_user(out_ptr, &msg) {
        let mut wake_caller = None;
        let daif_rb = irq_save();
        unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            if let Some(ci) = nx.find_cspace(pid) {
                if msg.cap != CAP_NONE {
                    if let Some(ent) = nx.cspaces[ci].remove(msg.cap) {
                        nx.dec_obj_ref(ent.obj);
                    }
                }
                if reply_handle > 0 {
                    if let Some(ent) = nx.cspaces[ci].remove(reply_handle as u32) {
                        if let KernelObject::Reply { slot, gen } = ent.obj {
                            if nx.replies[slot].state == ReplyState::Waiting
                                && nx.replies[slot].gen == gen
                            {
                                nx.replies[slot].state = ReplyState::Done(E_PIPE);
                                wake_caller = Some(nx.replies[slot].caller_tid);
                            }
                        }
                    }
                }
            }
        }
        irq_restore(daif_rb);
        if let Some(ctid) = wake_caller {
            let _ = wake_thread(ctid, E_PIPE);
        }
        return e;
    }
    reply_handle
}

fn sys_ipc_call(ep_cap: u32, req_ptr: usize, reply_ptr: usize) -> i64 {
    let mut msg: IpcMsg = match copy_struct_from_user(req_ptr) {
        Ok(m) => m,
        Err(e) => return e,
    };
    if let Err(e) = validate_msg_out_ptr(reply_ptr) {
        return e;
    }
    let pid = current_pid();
    let tid = current_tid();
    msg.sender_pid = pid;
    msg.sender_tid = tid;

    let daif = irq_save();
    let wake_tid;
    let (slot, gen) = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let Some(entry) = nx.cspaces[ci].get(ep_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let KernelObject::Endpoint {
            id: ep_id,
            gen: ep_gen,
        } = entry.obj
        else {
            irq_restore(daif);
            return E_BADCAP;
        };
        if (entry.rights & RIGHT_SEND) == 0 {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        if !nx.endpoints[ep_id].is_live_gen(ep_gen) {
            irq_restore(daif);
            return E_PIPE;
        }
        let transferred = match extract_transfer_cap(nx, pid, msg.cap) {
            Ok(t) => t,
            Err(e) => {
                irq_restore(daif);
                return e;
            }
        };
        let mut rslot = None;
        for i in 0..MAX_PENDING_REPLIES {
            if nx.replies[i].state == ReplyState::Empty {
                let Some(g) = nx.alloc_gen() else {
                    if let Some((obj, _)) = transferred {
                        nx.dec_obj_ref(obj);
                    }
                    irq_restore(daif);
                    return E_NOMEM;
                };
                nx.replies[i] = PendingReply {
                    state: ReplyState::Waiting,
                    gen: g,
                    caller_pid: pid,
                    caller_tid: tid,
                    server_pid: nx.endpoints[ep_id].owner_pid,
                    reply_msg: IpcMsg::empty(),
                    transferred: None,
                };
                rslot = Some((i, g));
                break;
            }
        }
        let Some((slot, gen)) = rslot else {
            if let Some((obj, _)) = transferred {
                nx.dec_obj_ref(obj);
            }
            irq_restore(daif);
            return E_NOMEM;
        };
        let qm = QueuedMsg {
            msg,
            transferred,
            reply_slot: Some((slot, gen)),
        };
        if !nx.endpoints[ep_id].push(qm) {
            nx.replies[slot] = PendingReply::empty();
            if let Some((obj, _)) = transferred {
                nx.dec_obj_ref(obj);
            }
            irq_restore(daif);
            return E_AGAIN;
        }
        nx.endpoints[ep_id].wait_recv_pid = None;
        wake_tid = nx.endpoints[ep_id].wait_recv_tid.take();
        IPC_CALLS.fetch_add(1, Ordering::Relaxed);
        (slot, gen)
    };
    irq_restore(daif);

    if let Some(rtid) = wake_tid {
        let _ = wake_thread(rtid, E_OK);
    }

    loop {
        let daif2 = irq_save();
        let done = unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            if nx.replies[slot].gen != gen {
                Some((E_PIPE, IpcMsg::empty()))
            } else if let ReplyState::Done(status) = nx.replies[slot].state {
                let mut rmsg = nx.replies[slot].reply_msg;
                if status == E_OK {
                    if let Some((obj, rights)) = nx.replies[slot].transferred.take() {
                        if let Some(ci) = nx.find_cspace(pid) {
                            if let Some(h) = nx.cspaces[ci].alloc_cap(obj, rights) {
                                rmsg.cap = h;
                            } else {
                                nx.dec_obj_ref(obj);
                                rmsg.cap = CAP_NONE;
                            }
                        } else {
                            nx.dec_obj_ref(obj);
                            rmsg.cap = CAP_NONE;
                        }
                    } else {
                        rmsg.cap = CAP_NONE;
                    }
                } else if let Some((obj, _)) = nx.replies[slot].transferred.take() {
                    nx.dec_obj_ref(obj);
                }
                nx.replies[slot] = PendingReply::empty();
                Some((status, rmsg))
            } else {
                None
            }
        };
        if let Some((status, rmsg)) = done {
            irq_restore(daif2);
            if status == E_OK {
                if let Err(e) = copy_struct_to_user(reply_ptr, &rmsg) {
                    // Address space changed while waiting: release any transferred cap installed in CSpace.
                    if rmsg.cap != CAP_NONE {
                        let daif_rb = irq_save();
                        unsafe {
                            let nx = &mut *addr_of_mut!(NEXUS);
                            if let Some(ci) = nx.find_cspace(pid) {
                                if let Some(ent) = nx.cspaces[ci].remove(rmsg.cap) {
                                    nx.dec_obj_ref(ent.obj);
                                }
                            }
                        }
                        irq_restore(daif_rb);
                    }
                    return e;
                }
            }
            return status;
        }
        let _ = block_current_locked(daif2);
    }
}

fn sys_ipc_reply(reply_cap: u32, reply_ptr: usize) -> i64 {
    let mut rmsg: IpcMsg = match copy_struct_from_user(reply_ptr) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let pid = current_pid();
    let tid = current_tid();
    rmsg.sender_pid = pid;
    rmsg.sender_tid = tid;

    let daif = irq_save();
    let mut wake_caller = None;
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let Some(entry) = nx.cspaces[ci].get(reply_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let KernelObject::Reply { slot, gen } = entry.obj else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let transferred = match extract_transfer_cap(nx, pid, rmsg.cap) {
            Ok(t) => t,
            Err(e) => {
                irq_restore(daif);
                return e;
            }
        };
        // Consume one-shot reply capability strictly on first use.
        let _ = nx.cspaces[ci].remove(reply_cap);

        if nx.replies[slot].state == ReplyState::Waiting && nx.replies[slot].gen == gen {
            nx.replies[slot].reply_msg = rmsg;
            nx.replies[slot].transferred = transferred;
            nx.replies[slot].state = ReplyState::Done(E_OK);
            wake_caller = Some(nx.replies[slot].caller_tid);
            IPC_REPLIES.fetch_add(1, Ordering::Relaxed);
            E_OK
        } else {
            if let Some((obj, _)) = transferred {
                nx.dec_obj_ref(obj);
            }
            E_PIPE
        }
    };
    irq_restore(daif);

    if let Some(ctid) = wake_caller {
        let _ = wake_thread(ctid, E_OK);
    }
    res
}

fn sys_svc_register(name_ptr: usize, name_len: usize, ep_cap: u32) -> i64 {
    let mut name_buf = [0u8; 32];
    let nlen = match copy_name_from_user(name_ptr, name_len, &mut name_buf) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        };
        if !nx.cspaces[ci].has_service_right(RIGHT_SVC_REGISTER) {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        let Some(entry) = nx.cspaces[ci].get(ep_cap) else {
            irq_restore(daif);
            return E_BADCAP;
        };
        let KernelObject::Endpoint {
            id: ep_id,
            gen: ep_gen,
        } = entry.obj
        else {
            irq_restore(daif);
            return E_BADCAP;
        };
        if (entry.rights & (RIGHT_RECV | RIGHT_GRANT)) != (RIGHT_RECV | RIGHT_GRANT) {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        if !nx.endpoints[ep_id].is_live_gen(ep_gen) {
            irq_restore(daif);
            return E_PIPE;
        }
        for i in 0..MAX_SERVICES {
            if nx.services[i].matches(&name_buf[..nlen]) {
                irq_restore(daif);
                return E_EXISTS;
            }
        }
        let mut reg = E_NOMEM;
        for i in 0..MAX_SERVICES {
            if !nx.services[i].used {
                nx.services[i] = ServiceEntry {
                    used: true,
                    name: name_buf,
                    name_len: nlen,
                    ep_id,
                    ep_gen,
                    owner_pid: pid,
                };
                SVC_REGISTERS.fetch_add(1, Ordering::Relaxed);
                reg = E_OK;
                break;
            }
        }
        reg
    };
    irq_restore(daif);
    res
}

fn sys_svc_lookup(name_ptr: usize, name_len: usize) -> i64 {
    let mut name_buf = [0u8; 32];
    let nlen = match copy_name_from_user(name_ptr, name_len, &mut name_buf) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let Some(ci) = nx.find_cspace(pid) else {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        };
        if !nx.cspaces[ci].has_service_right(RIGHT_SVC_LOOKUP) {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        let mut found_ep = None;
        for i in 0..MAX_SERVICES {
            if nx.services[i].matches(&name_buf[..nlen]) {
                let ep_id = nx.services[i].ep_id;
                let ep_gen = nx.services[i].ep_gen;
                if nx.endpoints[ep_id].is_live_gen(ep_gen) {
                    found_ep = Some((ep_id, ep_gen));
                }
                break;
            }
        }
        let Some((ep_id, ep_gen)) = found_ep else {
            irq_restore(daif);
            return E_NOTFOUND;
        };
        // Strictly attenuated: clients receive RIGHT_SEND ONLY (never RIGHT_RECV or RIGHT_GRANT)!
        match nx.cspaces[ci].alloc_cap(
            KernelObject::Endpoint {
                id: ep_id,
                gen: ep_gen,
            },
            RIGHT_SEND,
        ) {
            Some(h) => {
                SVC_LOOKUPS.fetch_add(1, Ordering::Relaxed);
                h as i64
            }
            None => E_NOMEM,
        }
    };
    irq_restore(daif);
    res
}

// ---- Foundation F05: V-SHM Shared Memory ----

fn shm_page_pa(shm_id: usize, shm_gen: u64, page_idx: usize) -> usize {
    let daif = irq_save();
    let pa = unsafe {
        let nx = &*addr_of!(NEXUS);
        if shm_id < MAX_SHM_OBJS
            && nx.shms[shm_id].matches(shm_gen)
            && page_idx < nx.shms[shm_id].num_pages
        {
            nx.shms[shm_id].pages[page_idx]
        } else {
            0
        }
    };
    irq_restore(daif);
    pa
}

fn sys_shm_create(size_bytes: usize) -> i64 {
    if size_bytes == 0 || size_bytes > MAX_SHM_PAGES * PAGE_SIZE {
        return E_INVAL;
    }
    let num_pages = (size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    let pid = current_pid();

    // Allocate scattered physical pages + Vec backing outside NEXUS lock (fail-safe on OOM).
    let mut pages = Vec::new();
    if pages.try_reserve_exact(num_pages).is_err() {
        return E_NOMEM;
    }
    for _ in 0..num_pages {
        let Some(pa) = PhysAllocator::alloc() else {
            for pa in pages.drain(..) {
                let _ = PhysAllocator::free(pa);
            }
            return E_NOMEM;
        };
        unsafe {
            core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
        }
        pages.push(pa);
    }

    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let mut slot = None;
        for i in 0..MAX_SHM_OBJS {
            if !nx.shms[i].used {
                slot = Some(i);
                break;
            }
        }
        let Some(shm_id) = slot else {
            irq_restore(daif);
            for pa in pages {
                let _ = PhysAllocator::free(pa);
            }
            return E_NOMEM;
        };
        let Some(gen) = nx.alloc_gen() else {
            irq_restore(daif);
            for pa in pages {
                let _ = PhysAllocator::free(pa);
            }
            return E_NOMEM;
        };
        nx.shms[shm_id].used = true;
        nx.shms[shm_id].gen = gen;
        nx.shms[shm_id].size_bytes = size_bytes;
        nx.shms[shm_id].num_pages = num_pages;
        nx.shms[shm_id].pages = pages;
        nx.shms[shm_id].handle_refs = 1;
        nx.shms[shm_id].map_refs = 0;

        let Some(cs) = nx.get_or_create_cspace(pid) else {
            nx.shms[shm_id].handle_refs = 0;
            nx.try_reclaim_shm(shm_id);
            irq_restore(daif);
            return E_NOMEM;
        };
        match cs.alloc_cap(
            KernelObject::Shm { id: shm_id, gen },
            RIGHT_SHM_READ | RIGHT_SHM_WRITE | RIGHT_GRANT,
        ) {
            Some(h) => {
                SHM_CREATED.fetch_add(1, Ordering::Relaxed);
                h as i64
            }
            None => {
                nx.shms[shm_id].handle_refs = 0;
                nx.try_reclaim_shm(shm_id);
                E_NOMEM
            }
        }
    };
    irq_restore(daif);
    res
}

fn sys_shm_map(shm_cap: u32, va_hint: usize, map_flags: u32) -> i64 {
    if (map_flags & !(SHM_MAP_READ | SHM_MAP_WRITE)) != 0 || (map_flags & SHM_MAP_READ) == 0 {
        return E_INVAL;
    }
    let want_write = (map_flags & SHM_MAP_WRITE) != 0;
    let pid = current_pid();

    // 1. Validate capability & pin map_refs tentatively
    let (shm_id, shm_gen, num_pages, map_slot) = {
        let daif = irq_save();
        let res = unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            let Some(ci) = nx.find_cspace(pid) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let Some(entry) = nx.cspaces[ci].get(shm_cap) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let KernelObject::Shm { id, gen } = entry.obj else {
                irq_restore(daif);
                return E_BADCAP;
            };
            if (entry.rights & RIGHT_SHM_READ) == 0 {
                CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                irq_restore(daif);
                return E_PERM;
            }
            if want_write && (entry.rights & RIGHT_SHM_WRITE) == 0 {
                CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                irq_restore(daif);
                return E_PERM;
            }
            if id >= MAX_SHM_OBJS || !nx.shms[id].matches(gen) {
                irq_restore(daif);
                return E_BADCAP;
            }
            let mut mslot = None;
            for i in 0..MAX_SHM_MAPS {
                if !nx.shm_maps[i].used {
                    mslot = Some(i);
                    break;
                }
            }
            let Some(mslot) = mslot else {
                irq_restore(daif);
                return E_NOMEM;
            };
            nx.shms[id].map_refs = nx.shms[id].map_refs.saturating_add(1);
            nx.shm_maps[mslot] = ShmMapping {
                used: true,
                pid,
                shm_id: id,
                shm_gen: gen,
                va: 0,
                num_pages: nx.shms[id].num_pages,
                _writable: want_write,
            };
            (id, gen, nx.shms[id].num_pages, mslot)
        };
        irq_restore(daif);
        res
    };

    // 2. Map into current AddressSpace (strict W^X: never executable, UXN=1, PXN=1)
    let page_flags = if want_write {
        PageFlags::USER_RW
    } else {
        PageFlags::USER_RO
    };
    let mapped_va = with_current_address_space_mut(|sp| {
        let base_va = if va_hint == 0 {
            sp.find_free_shm_va(num_pages).ok_or(E_NOMEM)?
        } else {
            if va_hint % PAGE_SIZE != 0 || !is_user_range(va_hint, num_pages * PAGE_SIZE) {
                return Err(E_INVAL);
            }
            va_hint
        };
        for i in 0..num_pages {
            let pa = shm_page_pa(shm_id, shm_gen, i);
            if pa == 0
                || sp
                    .map_user_page(base_va + i * PAGE_SIZE, pa, page_flags, false)
                    .is_err()
            {
                for k in 0..i {
                    let _ = sp.unmap_user_page(base_va + k * PAGE_SIZE);
                }
                return Err(E_EXISTS);
            }
        }
        Ok(base_va)
    });

    match mapped_va {
        Some(Ok(va)) => {
            let daif = irq_save();
            unsafe {
                let nx = &mut *addr_of_mut!(NEXUS);
                nx.shm_maps[map_slot].va = va;
            }
            irq_restore(daif);
            va as i64
        }
        other => {
            let err = match other {
                Some(Err(e)) => e,
                _ => E_FAULT,
            };
            let daif = irq_save();
            unsafe {
                let nx = &mut *addr_of_mut!(NEXUS);
                nx.shm_maps[map_slot] = ShmMapping::empty();
                if nx.shms[shm_id].matches(shm_gen) {
                    nx.shms[shm_id].map_refs = nx.shms[shm_id].map_refs.saturating_sub(1);
                    nx.try_reclaim_shm(shm_id);
                }
            }
            irq_restore(daif);
            err
        }
    }
}

fn sys_shm_unmap(va: usize) -> i64 {
    if va == 0 || va % PAGE_SIZE != 0 {
        return E_INVAL;
    }
    let pid = current_pid();
    let found = {
        let daif = irq_save();
        let mut res = None;
        unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            for i in 0..MAX_SHM_MAPS {
                if nx.shm_maps[i].used && nx.shm_maps[i].pid == pid && nx.shm_maps[i].va == va {
                    let m = nx.shm_maps[i];
                    nx.shm_maps[i] = ShmMapping::empty();
                    res = Some((m.shm_id, m.shm_gen, m.num_pages));
                    break;
                }
            }
        }
        irq_restore(daif);
        res
    };

    let Some((shm_id, shm_gen, num_pages)) = found else {
        return E_NOTFOUND;
    };

    let _ = with_current_address_space_mut(|sp| {
        for i in 0..num_pages {
            let _ = sp.unmap_user_page(va + i * PAGE_SIZE);
        }
    });

    let daif = irq_save();
    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        if shm_id < MAX_SHM_OBJS && nx.shms[shm_id].matches(shm_gen) {
            nx.shms[shm_id].map_refs = nx.shms[shm_id].map_refs.saturating_sub(1);
            nx.try_reclaim_shm(shm_id);
        }
    }
    irq_restore(daif);
    E_OK
}

fn sys_shm_info(shm_cap: u32, out_ptr: usize) -> i64 {
    let pid = current_pid();
    let info = {
        let daif = irq_save();
        let res = unsafe {
            let nx = &*addr_of!(NEXUS);
            let Some(ci) = nx.find_cspace(pid) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let Some(entry) = nx.cspaces[ci].get(shm_cap) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let KernelObject::Shm { id, gen } = entry.obj else {
                irq_restore(daif);
                return E_BADCAP;
            };
            if id >= MAX_SHM_OBJS || !nx.shms[id].matches(gen) {
                irq_restore(daif);
                return E_BADCAP;
            }
            let s = &nx.shms[id];
            ShmInfo {
                size_bytes: s.size_bytes as u64,
                num_pages: s.num_pages as u32,
                rights: entry.rights,
                map_count: s.map_refs,
                handle_refs: s.handle_refs,
            }
        };
        irq_restore(daif);
        res
    };
    match copy_struct_to_user(out_ptr, &info) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

// ---- Foundation F01: Capability-gated VirtIO Block syscalls ----

fn lookup_blk_cap(pid: u32, blk_cap: u32, need_right: u32) -> Result<usize, i64> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &*addr_of!(NEXUS);
        if let Some(ci) = nx.find_cspace(pid) {
            if let Some(entry) = nx.cspaces[ci].get(blk_cap) {
                if let KernelObject::BlockDev { id, .. } = entry.obj {
                    if (entry.rights & need_right) == need_right {
                        Ok(id)
                    } else {
                        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                        Err(E_PERM)
                    }
                } else {
                    Err(E_BADCAP)
                }
            } else {
                Err(E_BADCAP)
            }
        } else {
            Err(E_BADCAP)
        }
    };
    irq_restore(daif);
    res
}

fn sys_blk_info(blk_cap: u32, out_ptr: usize) -> i64 {
    let dev_id = match lookup_blk_cap(current_pid(), blk_cap, RIGHT_BLK_READ) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let Some(info) = veltrix_virtio::device_info(dev_id) else {
        return E_NOTFOUND;
    };
    let out = BlkInfo {
        capacity_sectors: info.capacity_sectors,
        sector_size: info.sector_size,
        read_only: info.read_only as u32,
        device_id: info.id as u32,
        // `_pad` bit0: VirtIO FLUSH negotiated (REQ-VOS-STORAGE-DURABILITY-001).
        _pad: info.flush_supported as u32,
    };
    match copy_struct_to_user(out_ptr, &out) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

fn map_blk_err(e: BlkError) -> i64 {
    match e {
        BlkError::NoDevice => E_NOTFOUND,
        BlkError::OutOfBounds => E_INVAL,
        BlkError::ReadOnly => E_PERM,
        BlkError::BadBuffer => E_INVAL,
        BlkError::IoError | BlkError::Unsupported => E_IO,
        BlkError::Timeout => E_TIMEOUT,
        BlkError::Busy => E_BUSY,
    }
}

fn sys_blk_flush(blk_cap: u32) -> i64 {
    let dev_id = match lookup_blk_cap(current_pid(), blk_cap, RIGHT_BLK_WRITE) {
        Ok(id) => id,
        Err(e) => return e,
    };
    match veltrix_virtio::flush_device(dev_id) {
        Ok(()) => E_OK,
        Err(e) => map_blk_err(e),
    }
}

fn sys_blk_io(write: bool, blk_cap: u32, lba: u64, count: usize, user_buf: usize) -> i64 {
    if count == 0 || count > 64 {
        return E_INVAL;
    }
    let need = if write {
        RIGHT_BLK_WRITE
    } else {
        RIGHT_BLK_READ
    };
    let dev_id = match lookup_blk_cap(current_pid(), blk_cap, need) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let total_bytes = count * SECTOR_SIZE;
    // Validate full user range accessibility upfront (including cross-page boundary checks!).
    let range_ok = with_current_address_space(|sp| {
        if write {
            sp.is_user_range_readable(user_buf, total_bytes)
        } else {
            sp.is_user_range_writable(user_buf, total_bytes)
        }
    });
    if range_ok != Some(true) {
        return E_FAULT;
    }

    // Stream in 4-sector (2 KiB) chunks to keep kernel stack usage compact.
    let mut kbuf = [0u8; 4 * SECTOR_SIZE];
    let mut done_sectors = 0usize;
    while done_sectors < count {
        let chunk_secs = (count - done_sectors).min(4);
        let chunk_bytes = chunk_secs * SECTOR_SIZE;
        let cur_va = user_buf + done_sectors * SECTOR_SIZE;
        let Some(cur_lba) = lba.checked_add(done_sectors as u64) else {
            return E_INVAL;
        };
        if write {
            let copied = with_current_address_space(|sp| {
                sp.copy_from_user(cur_va, &mut kbuf[..chunk_bytes])
            });
            if copied != Some(Ok(())) {
                return E_FAULT;
            }
            if let Err(e) = veltrix_virtio::write_sectors(dev_id, cur_lba, &kbuf[..chunk_bytes]) {
                return map_blk_err(e);
            }
        } else {
            if let Err(e) =
                veltrix_virtio::read_sectors(dev_id, cur_lba, &mut kbuf[..chunk_bytes])
            {
                return map_blk_err(e);
            }
            let copied = with_current_address_space(|sp| {
                sp.copy_to_user(cur_va, &kbuf[..chunk_bytes])
            });
            if copied != Some(Ok(())) {
                return E_FAULT;
            }
        }
        done_sectors += chunk_secs;
    }
    total_bytes as i64
}

// ---- Foundation F03/F04: Process Spawn from SHM, Wait, Kill ----

fn check_proc_auth(pid: u32, cap: u32, right: u32) -> Result<(), i64> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &*addr_of!(NEXUS);
        if let Some(ci) = nx.find_cspace(pid) {
            if let Some(entry) = nx.cspaces[ci].get(cap) {
                if entry.obj == KernelObject::ProcAuthority {
                    if (entry.rights & right) == right {
                        Ok(())
                    } else {
                        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                        Err(E_PERM)
                    }
                } else {
                    Err(E_BADCAP)
                }
            } else {
                Err(E_BADCAP)
            }
        } else {
            Err(E_BADCAP)
        }
    };
    irq_restore(daif);
    res
}

fn sys_proc_spawn_shm(
    proc_auth_cap: u32,
    name_ptr: usize,
    name_len: usize,
    shm_cap: u32,
    elf_len: usize,
    grant_flags: u64,
) -> i64 {
    let caller_pid = current_pid();
    if let Err(e) = check_proc_auth(caller_pid, proc_auth_cap, RIGHT_PROC_SPAWN) {
        return e;
    }
    let mut name_buf = [0u8; 32];
    let nlen = match copy_name_from_user(name_ptr, name_len, &mut name_buf) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let name_str = core::str::from_utf8(&name_buf[..nlen]).unwrap_or("ext");

    // Pin map_refs and copy the scattered physical page table list into a small Vec (zero contiguous PMM alloc!).
    let mut page_vec = Vec::new();
    let (shm_id, shm_gen) = {
        let daif = irq_save();
        let res = unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            let Some(ci) = nx.find_cspace(caller_pid) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let Some(entry) = nx.cspaces[ci].get(shm_cap) else {
                irq_restore(daif);
                return E_BADCAP;
            };
            let KernelObject::Shm { id, gen } = entry.obj else {
                irq_restore(daif);
                return E_BADCAP;
            };
            if (entry.rights & RIGHT_SHM_READ) == 0 {
                CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                irq_restore(daif);
                return E_PERM;
            }
            if id >= MAX_SHM_OBJS || !nx.shms[id].matches(gen) {
                irq_restore(daif);
                return E_BADCAP;
            }
            if elf_len == 0 || elf_len > nx.shms[id].size_bytes {
                irq_restore(daif);
                return E_INVAL;
            }
            let np = nx.shms[id].num_pages;
            if page_vec.try_reserve_exact(np).is_err() {
                irq_restore(daif);
                return E_NOMEM;
            }
            page_vec.extend_from_slice(&nx.shms[id].pages[..np]);
            nx.shms[id].map_refs = nx.shms[id].map_refs.saturating_add(1);
            (id, gen)
        };
        irq_restore(daif);
        res
    };

    let spawn_res = spawn_user_elf_pages(name_str, &page_vec, elf_len, 0, 0);
    drop(page_vec);
    unpin_shm(shm_id, shm_gen);

    match spawn_res {
        Ok((child_pid, _tid)) => {
            // Apply least-privilege initial capabilities to child
            let mut svc_rights = 0u32;
            if (grant_flags & SPAWN_GRANT_SVC_LOOKUP) != 0 {
                svc_rights |= RIGHT_SVC_LOOKUP;
            }
            if (grant_flags & SPAWN_GRANT_SVC_REGISTER) != 0 {
                svc_rights |= RIGHT_SVC_REGISTER;
            }
            if svc_rights != 0 {
                let _ = grant_service_authority(child_pid, svc_rights);
            }
            if (grant_flags & SPAWN_GRANT_CONSOLE) != 0 {
                let _ = grant_console_authority(child_pid);
            }
            if (grant_flags & SPAWN_GRANT_BLK0_RO) != 0 {
                let _ = grant_block_device(child_pid, 0, RIGHT_BLK_READ);
            }
            if (grant_flags & SPAWN_GRANT_BLK1_RW) != 0 {
                let _ = grant_block_device(child_pid, 1, RIGHT_BLK_READ | RIGHT_BLK_WRITE);
            }
            if (grant_flags & SPAWN_GRANT_NET0) != 0 {
                let _ = grant_net_device(child_pid, 0, RIGHT_NET_RX | RIGHT_NET_TX);
            }
            if (grant_flags & SPAWN_GRANT_DISPLAY) != 0 && current_has_display() {
                let _ = grant_display_authority(child_pid);
            }
            if (grant_flags & SPAWN_GRANT_POWER) != 0 && current_has_power() {
                let _ = grant_power_authority(child_pid);
            }
            if (grant_flags & SPAWN_GRANT_AUDIO) != 0 && current_has_audio() {
                let _ = grant_audio_authority(child_pid);
            }
            EXT_PROCS_SPAWNED.fetch_add(1, Ordering::Relaxed);
            child_pid as i64
        }
        Err(SpawnError::Elf(_)) => E_INVAL,
        Err(SpawnError::NoMemory) => E_NOMEM,
        Err(SpawnError::NoSlot) => E_AGAIN,
        Err(_) => E_FAULT,
    }
}

fn unpin_shm(shm_id: usize, shm_gen: u64) {
    let daif = irq_save();
    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        if shm_id < MAX_SHM_OBJS && nx.shms[shm_id].matches(shm_gen) {
            nx.shms[shm_id].map_refs = nx.shms[shm_id].map_refs.saturating_sub(1);
            nx.try_reclaim_shm(shm_id);
        }
    }
    irq_restore(daif);
}

fn sys_proc_wait(proc_auth_cap: u32, target_pid: u32, nonblock: bool) -> i64 {
    if target_pid == 0 {
        return E_INVAL;
    }
    if let Err(e) = check_proc_auth(current_pid(), proc_auth_cap, RIGHT_PROC_MANAGE) {
        return e;
    }
    loop {
        if process_state(target_pid).is_none() {
            return E_NOTFOUND;
        }
        if let Some(ex) = poll_process_exit(target_pid) {
            let packed = ((ex.faulted as u64) << 32) | ((ex.exit_code as u32) as u64);
            return packed as i64;
        }
        if nonblock {
            return E_AGAIN;
        }
        sleep_ticks(1);
    }
}

fn sys_proc_kill(proc_auth_cap: u32, target_pid: u32) -> i64 {
    if target_pid == 0 {
        return E_PERM;
    }
    if let Err(e) = check_proc_auth(current_pid(), proc_auth_cap, RIGHT_PROC_MANAGE) {
        return e;
    }
    if kill_process(target_pid) {
        E_OK
    } else {
        E_NOTFOUND
    }
}

// ---- Foundation F06: Real live kernel telemetry (`SYS_SYSINFO`) ----

fn sys_sysinfo(kind: u64, idx: usize, out_ptr: usize) -> i64 {
    match kind {
        SYSINFO_MEM => {
            reap_dead();
            let (shm_objs, shm_pages) = shm_live_counts();
            let (active_procs, active_threads) = active_counts();
            let info = MemInfo {
                total_pages: PhysAllocator::total_pages() as u64,
                free_pages: PhysAllocator::free_pages() as u64,
                page_size: PAGE_SIZE as u64,
                shm_objects: shm_objs,
                shm_pages,
                active_procs,
                active_threads,
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_PROC => {
            let Some(info) = proc_info(idx) else {
                return E_NOTFOUND;
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_SERVICE => {
            if idx >= MAX_SERVICES {
                return E_NOTFOUND;
            }
            let info = {
                let daif = irq_save();
                let res = unsafe {
                    let nx = &*addr_of!(NEXUS);
                    let sv = &nx.services[idx];
                    if !sv.used {
                        None
                    } else {
                        Some(SvcInfo {
                            used: 1,
                            owner_pid: sv.owner_pid,
                            name_len: sv.name_len as u32,
                            _pad: 0,
                            name: sv.name,
                        })
                    }
                };
                irq_restore(daif);
                res
            };
            let Some(info) = info else {
                return E_NOTFOUND;
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_VERSION => {
            let info = {
                let daif = irq_save();
                let v = unsafe { (*addr_of!(NEXUS)).version_info };
                irq_restore(daif);
                v
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_HEAP => {
            let st = veltrix_heap::stats();
            let info = HeapInfo {
                live_bytes: st.live_bytes as u64,
                peak_bytes: st.peak_bytes as u64,
                pages_held: st.pages_held as u64,
                pages_reclaimed: st.pages_reclaimed as u64,
                alloc_ops: st.alloc_ops as u64,
                free_ops: st.free_ops as u64,
                coalesces: st.coalesces as u64,
                ooms: st.ooms as u64,
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_RESOURCES => {
            let pid = current_pid();
            let (processes, threads) = active_counts();
            let daif = irq_save();
            let snapshot = unsafe {
                let nx = &*addr_of!(NEXUS);
                let allowed = nx
                    .find_cspace(pid)
                    .map(|idx| nx.cspaces[idx].has_console_right())
                    .unwrap_or(false);
                if allowed {
                    Some(nx.live_resource_counts())
                } else {
                    None
                }
            };
            irq_restore(daif);
            let Some((capabilities, ipc_endpoints, ipc_replies, shm_objects)) = snapshot else {
                CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                return E_PERM;
            };
            let info = ResourceInfo {
                capabilities,
                ipc_endpoints,
                ipc_replies,
                shm_objects,
                processes,
                threads,
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        SYSINFO_KERNEL_STATS => {
            let info = KernelStatsInfo {
                active_cores: 1,
                smp_enabled: 0,
                pt_pages_alloc: veltrix_vmm::PT_PAGES_ALLOCATED.load(Ordering::Relaxed),
                pt_pages_reclaimed: veltrix_vmm::PT_PAGES_RECLAIMED.load(Ordering::Relaxed),
                ipc_calls: IPC_CALLS.load(Ordering::Relaxed),
                cap_denies: CAP_DENIES.load(Ordering::Relaxed),
                fault_cleanups: FAULT_CLEANUPS.load(Ordering::Relaxed),
                shm_created: SHM_CREATED.load(Ordering::Relaxed),
                shm_reclaimed: SHM_RECLAIMED.load(Ordering::Relaxed),
            };
            match copy_struct_to_user(out_ptr, &info) {
                Ok(()) => E_OK,
                Err(e) => e,
            }
        }
        _ => E_INVAL,
    }
}

// ---- Awakening 0.1.0: Capability-gated VirtIO Network syscalls ----

fn lookup_net_cap(pid: u32, net_cap: u32, need_right: u32) -> Result<usize, i64> {
    let daif = irq_save();
    let res = unsafe {
        let nx = &*addr_of!(NEXUS);
        if let Some(ci) = nx.find_cspace(pid) {
            if let Some(entry) = nx.cspaces[ci].get(net_cap) {
                if let KernelObject::NetDev { id, .. } = entry.obj {
                    if (entry.rights & need_right) == need_right {
                        Ok(id)
                    } else {
                        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
                        Err(E_PERM)
                    }
                } else {
                    Err(E_BADCAP)
                }
            } else {
                Err(E_BADCAP)
            }
        } else {
            Err(E_BADCAP)
        }
    };
    irq_restore(daif);
    res
}

fn sys_net_info(net_cap: u32, out_ptr: usize) -> i64 {
    if let Err(e) = lookup_net_cap(current_pid(), net_cap, RIGHT_NET_RX) {
        return e;
    }
    let Some(ni) = veltrix_virtio::net::net_info() else {
        return E_NOTFOUND;
    };
    let out = NetInfo {
        mac: ni.mac,
        link_up: ni.link_up as u16,
        mtu: 1500,
        tx_packets: veltrix_virtio::net::NET_TX_PACKETS.load(Ordering::Relaxed),
        rx_packets: veltrix_virtio::net::NET_RX_PACKETS.load(Ordering::Relaxed),
        tx_bytes: veltrix_virtio::net::NET_TX_BYTES.load(Ordering::Relaxed),
        rx_bytes: veltrix_virtio::net::NET_RX_BYTES.load(Ordering::Relaxed),
    };
    match copy_struct_to_user(out_ptr, &out) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

fn sys_net_tx(net_cap: u32, frame_ptr: usize, frame_len: usize) -> i64 {
    if frame_len < 14 || frame_len > veltrix_virtio::net::MAX_FRAME_LEN {
        return E_INVAL;
    }
    if let Err(e) = lookup_net_cap(current_pid(), net_cap, RIGHT_NET_TX) {
        return e;
    }
    if with_current_address_space(|sp| sp.is_user_range_readable(frame_ptr, frame_len))
        != Some(true)
    {
        return E_FAULT;
    }
    let mut kbuf = [0u8; veltrix_virtio::net::MAX_FRAME_LEN];
    if with_current_address_space(|sp| sp.copy_from_user(frame_ptr, &mut kbuf[..frame_len]))
        != Some(Ok(()))
    {
        return E_FAULT;
    }
    match veltrix_virtio::net::tx_frame(&kbuf[..frame_len]) {
        Ok(n) => n as i64,
        Err(()) => E_IO,
    }
}

fn sys_net_rx(net_cap: u32, out_ptr: usize, max_len: usize) -> i64 {
    if max_len < 64 || max_len > veltrix_virtio::net::MAX_FRAME_LEN {
        return E_INVAL;
    }
    if let Err(e) = lookup_net_cap(current_pid(), net_cap, RIGHT_NET_RX) {
        return e;
    }
    if with_current_address_space(|sp| sp.is_user_range_writable(out_ptr, max_len)) != Some(true) {
        return E_FAULT;
    }
    let mut kbuf = [0u8; veltrix_virtio::net::MAX_FRAME_LEN];
    let Some(n) = veltrix_virtio::net::rx_frame(&mut kbuf[..max_len]) else {
        return E_AGAIN;
    };
    if with_current_address_space(|sp| sp.copy_to_user(out_ptr, &kbuf[..n])) != Some(Ok(())) {
        return E_FAULT;
    }
    n as i64
}

fn sys_net_reset(net_cap: u32) -> i64 {
    if let Err(e) = lookup_net_cap(current_pid(), net_cap, RIGHT_NET_RX | RIGHT_NET_TX) {
        return e;
    }
    if veltrix_virtio::net::reset_net() {
        E_OK
    } else {
        E_IO
    }
}

// ---- Network Foundation 0.1.0: Cryptographic CSPRNG syscalls (strict fail-closed) ----

fn sys_anon_map(len: usize) -> i64 {
    const MAX_BYTES: usize = 32 * 1024 * 1024;
    if len == 0 || len > MAX_BYTES {
        return E_INVAL;
    }
    let pages = (len + PAGE_SIZE - 1) / PAGE_SIZE;
    match with_current_address_space_mut(|space| space.map_anon(pages)) {
        Some(Ok(va)) => va as i64,
        Some(Err(())) => E_NOMEM,
        None => E_FAULT,
    }
}

fn sys_anon_unmap(va: usize, len: usize) -> i64 {
    if len == 0 || va % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
        return E_INVAL;
    }
    let pages = len / PAGE_SIZE;
    match with_current_address_space_mut(|space| space.unmap_anon(va, pages)) {
        Some(Ok(())) => E_OK,
        Some(Err(())) => E_INVAL,
        None => E_FAULT,
    }
}

fn sys_getrandom(buf_ptr: usize, len: usize, flags: u64) -> i64 {
    if flags != 0 || len == 0 || len > 256 {
        return E_INVAL;
    }
    if with_current_address_space(|sp| sp.is_user_range_writable(buf_ptr, len)) != Some(true) {
        return E_FAULT;
    }
    let mut kbuf = [0u8; 256];
    let daif = irq_save();
    let res = veltrix_rng::fill_bytes(&mut kbuf[..len]);
    irq_restore(daif);
    let n = match res {
        Ok(n) => n,
        Err(veltrix_rng::RngError::NoEntropy) => return E_NOTFOUND,
        Err(veltrix_rng::RngError::HealthCheckFailed) => return E_IO,
        Err(veltrix_rng::RngError::InvalidLen) => return E_INVAL,
    };
    let copy_res = with_current_address_space(|sp| sp.copy_to_user(buf_ptr, &kbuf[..n]));
    // Zeroize kernel stack bounce buffer unconditionally
    for b in kbuf[..n].iter_mut() {
        unsafe {
            core::ptr::write_volatile(b as *mut u8, 0);
        }
    }
    if copy_res != Some(Ok(())) {
        return E_FAULT;
    }
    n as i64
}

fn sys_rng_info(out_ptr: usize) -> i64 {
    let daif = irq_save();
    let info = veltrix_rng::info();
    irq_restore(daif);
    match copy_struct_to_user(out_ptr, &info) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

// ---- Genesis Day 0.2.0: Display, VirtIO-Input, Hardware RTC, PSCI Power & GUI TTY ----

fn current_has_display() -> bool {
    let pid = current_pid();
    let daif = irq_save();
    let ok = unsafe {
        let nx = &*addr_of!(NEXUS);
        nx.find_cspace(pid)
            .map(|ci| nx.cspaces[ci].has_display_right())
            .unwrap_or(false)
    };
    irq_restore(daif);
    ok
}

fn current_has_power() -> bool {
    let pid = current_pid();
    let daif = irq_save();
    let ok = unsafe {
        let nx = &*addr_of!(NEXUS);
        nx.find_cspace(pid)
            .map(|ci| nx.cspaces[ci].has_power_right())
            .unwrap_or(false)
    };
    irq_restore(daif);
    ok
}

fn current_has_audio() -> bool {
    let pid = current_pid();
    let daif = irq_save();
    let ok = unsafe {
        let nx = &*addr_of!(NEXUS);
        nx.find_cspace(pid)
            .map(|ci| nx.cspaces[ci].has_audio_right())
            .unwrap_or(false)
    };
    irq_restore(daif);
    ok
}

fn sys_fb_info(out_ptr: usize) -> i64 {
    let pid = current_pid();
    let Some(desc) = veltrix_display::framebuffer() else {
        return E_NOTFOUND;
    };
    let mapped = with_process_address_space_mut(pid, |sp| {
        if sp.translate_user(USER_FB_BASE).is_some() {
            (USER_FB_BASE + (desc.phys_base & (PAGE_SIZE - 1))) as u64
        } else {
            0u64
        }
    })
    .unwrap_or(0);
    let info = FbInfo {
        width: desc.width,
        height: desc.height,
        stride_pixels: desc.stride_pixels,
        pixel_format: desc.pixel_format,
        size_bytes: desc.size_bytes as u64,
        mapped_va: mapped,
    };
    match copy_struct_to_user(out_ptr, &info) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

fn sys_fb_map() -> i64 {
    if !current_has_display() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    let Some(desc) = veltrix_display::framebuffer() else {
        return E_NOTFOUND;
    };
    let off = desc.phys_base & (PAGE_SIZE - 1);
    let base_pa = desc.phys_base & !(PAGE_SIZE - 1);
    let total = off.saturating_add(desc.size_bytes);
    let npages = (total + PAGE_SIZE - 1) / PAGE_SIZE;
    if npages == 0 || npages > (16 * 1024 * 1024 / PAGE_SIZE) {
        return E_INVAL;
    }
    let res = with_current_address_space_mut(|sp| {
        if sp.translate_user(USER_FB_BASE).is_some() {
            return Ok(USER_FB_BASE + off);
        }
        for i in 0..npages {
            let va = USER_FB_BASE + i * PAGE_SIZE;
            let pa = base_pa + i * PAGE_SIZE;
            if sp.map_user_fb_page(va, pa, desc.in_ram).is_err() {
                for j in 0..i {
                    let _ = sp.unmap_user_page(USER_FB_BASE + j * PAGE_SIZE);
                }
                return Err(E_NOMEM);
            }
        }
        Ok(USER_FB_BASE + off)
    });
    match res {
        Some(Ok(va)) => {
            if desc.in_ram {
                clean_dcache_range(desc.phys_base, desc.size_bytes);
            }
            va as i64
        }
        Some(Err(e)) => e,
        None => E_FAULT,
    }
}

fn sys_fb_flush(x: u32, y: u32, w: u32, h: u32) -> i64 {
    if !current_has_display() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    let Some(desc) = veltrix_display::framebuffer() else {
        return E_NOTFOUND;
    };
    if !desc.in_ram {
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)); }
        return E_OK;
    }
    let _ = x;
    let y0 = (y as usize).min(desc.height as usize);
    let rows = if w == 0 || h == 0 {
        desc.height as usize
    } else {
        (h as usize).min((desc.height as usize).saturating_sub(y0))
    };
    let stride_bytes = (desc.stride_pixels as usize).saturating_mul(4);
    let off = y0.saturating_mul(stride_bytes);
    let len = rows.saturating_mul(stride_bytes).min(desc.size_bytes.saturating_sub(off));
    if len > 0 {
        clean_dcache_range(desc.phys_base + off, len);
    }
    E_OK
}

fn sys_input_poll(out_ptr: usize, max_events: usize) -> i64 {
    if !current_has_display() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    if max_events == 0 {
        return 0;
    }
    let cap = max_events.min(64);
    let byte_len = cap * size_of::<InputEvent>();
    if with_current_address_space(|sp| sp.is_user_range_writable(out_ptr, byte_len)) != Some(true) {
        return E_FAULT;
    }
    let mut kbuf = [InputEvent::empty(); 64];
    let got = veltrix_virtio::input::poll_events(&mut kbuf[..cap]);
    if got > 0 {
        let raw = unsafe {
            core::slice::from_raw_parts(kbuf.as_ptr() as *const u8, got * size_of::<InputEvent>())
        };
        if with_current_address_space(|sp| sp.copy_to_user(out_ptr, raw)) != Some(Ok(())) {
            return E_FAULT;
        }
    }
    got as i64
}

fn sys_rtc_read() -> i64 {
    veltrix_display::rtc_unix_secs() as i64
}

fn sys_power(op: u64) -> i64 {
    if !current_has_power() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    match op {
        POWER_OP_SHUTDOWN => veltrix_display::psci_shutdown(),
        POWER_OP_REBOOT => veltrix_display::psci_reboot(),
        _ => E_INVAL,
    }
}

fn sys_tty_ctl(op: u64, ptr: usize, len: usize) -> i64 {
    if !current_has_display() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    match op {
        TTY_OP_ATTACH => {
            veltrix_uart::tty_set_enabled(true);
            E_OK
        }
        TTY_OP_DETACH => {
            veltrix_uart::tty_set_enabled(false);
            E_OK
        }
        TTY_OP_READ_OUT => {
            if len == 0 {
                return 0;
            }
            let cap = len.min(4096);
            if with_current_address_space(|sp| sp.is_user_range_writable(ptr, cap)) != Some(true) {
                return E_FAULT;
            }
            let mut kbuf = [0u8; 512];
            let mut total = 0usize;
            while total < cap {
                let want = (cap - total).min(kbuf.len());
                let got = veltrix_uart::tty_drain_out(&mut kbuf[..want]);
                if got == 0 {
                    break;
                }
                if with_current_address_space(|sp| sp.copy_to_user(ptr + total, &kbuf[..got]))
                    != Some(Ok(()))
                {
                    return E_FAULT;
                }
                total += got;
            }
            total as i64
        }
        TTY_OP_WRITE_IN => {
            if len == 0 {
                return 0;
            }
            if len > 256 {
                return E_INVAL;
            }
            if with_current_address_space(|sp| sp.is_user_range_readable(ptr, len)) != Some(true) {
                return E_FAULT;
            }
            let mut kbuf = [0u8; 256];
            if with_current_address_space(|sp| sp.copy_from_user(ptr, &mut kbuf[..len]))
                != Some(Ok(()))
            {
                return E_FAULT;
            }
            veltrix_uart::inject_rx(&kbuf[..len]);
            len as i64
        }
        _ => E_INVAL,
    }
}

fn sys_audio_info(out_ptr: usize) -> i64 {
    let info = veltrix_virtio::sound::info();
    match copy_struct_to_user(out_ptr, &info) {
        Ok(()) => E_OK,
        Err(e) => e,
    }
}

fn sys_audio_ctl(op: u64) -> i64 {
    if !current_has_audio() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    if !veltrix_virtio::sound::is_present() {
        return E_NOTFOUND;
    }
    if veltrix_virtio::sound::ctl(op).is_ok() {
        E_OK
    } else {
        E_IO
    }
}

fn sys_audio_write(ptr: usize, len: usize) -> i64 {
    if !current_has_audio() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    if !veltrix_virtio::sound::is_present() {
        return E_NOTFOUND;
    }
    if len == 0 {
        return 0;
    }
    let take = len.min(8192);
    if with_current_address_space(|sp| sp.is_user_range_readable(ptr, take)) != Some(true) {
        return E_FAULT;
    }
    let mut kbuf = [0u8; 4096];
    let mut done = 0usize;
    while done < take {
        let step = (take - done).min(kbuf.len());
        if with_current_address_space(|sp| sp.copy_from_user(ptr + done, &mut kbuf[..step])) != Some(Ok(())) {
            return E_FAULT;
        }
        match veltrix_virtio::sound::write_pcm(&kbuf[..step]) {
            Ok(n) => done += n,
            Err(()) => return if done > 0 { done as i64 } else { E_IO },
        }
    }
    done as i64
}

fn sys_audio_read(ptr: usize, len: usize) -> i64 {
    if !current_has_audio() {
        CAP_DENIES.fetch_add(1, Ordering::Relaxed);
        return E_PERM;
    }
    if !veltrix_virtio::sound::is_present() {
        return E_NOTFOUND;
    }
    if len == 0 {
        return 0;
    }
    let want = len.min(3072);
    if with_current_address_space(|sp| sp.is_user_range_writable(ptr, want)) != Some(true) {
        return E_FAULT;
    }
    let mut kbuf = [0u8; 3072];
    match veltrix_virtio::sound::read_pcm(&mut kbuf[..want]) {
        Ok(got) => {
            if got > 0
                && with_current_address_space(|sp| sp.copy_to_user(ptr, &kbuf[..got])) != Some(Ok(()))
            {
                return E_FAULT;
            }
            got as i64
        }
        Err(()) => E_IO,
    }
}

