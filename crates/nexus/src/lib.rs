#![no_std]

//! Veltrix Native — Nexus 0.0.4
//! - Native kernel IPC endpoints (SEND / RECV / synchronous CALL / one-shot REPLY + cap transfer)
//! - Per-process Capability Table (CSpace) with strict monotonic attenuation
//! - Capability-gated Service Registration & Discovery
//! - Automatic process fault cleanup (endpoint teardown, caller E_PIPE wakeup, stale service removal)

use core::mem::size_of;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_abi::*;
use veltrix_exception::{irq_restore, irq_save, TrapFrame};
use veltrix_sched::{
    block_current_locked, current_pid, current_tid, wake_thread, with_current_address_space,
};
use veltrix_uart;

pub const MAX_CSPACES: usize = 32;
pub const MAX_CAPS_PER_PROC: usize = 32; // Handle 0 reserved; valid handles 1..31
pub const MAX_ENDPOINTS: usize = 32;
pub const EP_QUEUE_CAP: usize = 8;
pub const MAX_PENDING_REPLIES: usize = 32;
pub const MAX_SERVICES: usize = 16;

pub static IPC_SENDS: AtomicU64 = AtomicU64::new(0);
pub static IPC_RECVS: AtomicU64 = AtomicU64::new(0);
pub static IPC_CALLS: AtomicU64 = AtomicU64::new(0);
pub static IPC_REPLIES: AtomicU64 = AtomicU64::new(0);
pub static CAP_DENIES: AtomicU64 = AtomicU64::new(0);
pub static SVC_REGISTERS: AtomicU64 = AtomicU64::new(0);
pub static SVC_LOOKUPS: AtomicU64 = AtomicU64::new(0);
pub static FAULT_CLEANUPS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelObject {
    Empty,
    Endpoint { id: usize, gen: u32 },
    Reply { slot: usize, gen: u32 },
    ServiceAuthority,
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
        // Reserve handle 0 so > 0 unambiguously indicates a valid handle.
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
}

#[derive(Clone, Copy)]
struct QueuedMsg {
    msg: IpcMsg,
    transferred: Option<(KernelObject, u32)>,
    reply_slot: Option<(usize, u32)>,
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
    gen: u32,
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
    fn is_live_gen(&self, gen: u32) -> bool {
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
    gen: u32,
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
    ep_gen: u32,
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

struct NexusState {
    cspaces: [CSpace; MAX_CSPACES],
    endpoints: [Endpoint; MAX_ENDPOINTS],
    replies: [PendingReply; MAX_PENDING_REPLIES],
    services: [ServiceEntry; MAX_SERVICES],
    next_gen: u32,
}

impl NexusState {
    const fn new() -> Self {
        const CS: CSpace = CSpace::empty();
        const EP: Endpoint = Endpoint::empty();
        const PR: PendingReply = PendingReply::empty();
        const SV: ServiceEntry = ServiceEntry::empty();
        Self {
            cspaces: [CS; MAX_CSPACES],
            endpoints: [EP; MAX_ENDPOINTS],
            replies: [PR; MAX_PENDING_REPLIES],
            services: [SV; MAX_SERVICES],
            next_gen: 1,
        }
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
}

static mut NEXUS: NexusState = NexusState::new();

pub fn init() {
    let daif = irq_save();
    unsafe {
        *addr_of_mut!(NEXUS) = NexusState::new();
    }
    veltrix_uart::print("[nexus] IPC + Capability + ServiceRegistry initialized\r\n");
    irq_restore(daif);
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

/// Automatic fault & exit cleanup hook registered with `veltrix-sched`.
/// Tears down all endpoints owned by `dead_pid`, removes its registered services,
/// and wakes every blocked IPC caller/receiver with `E_PIPE` so nobody hangs or crashes!
pub fn on_process_terminate(dead_pid: u32, faulted: bool) {
    let daif = irq_save();
    let mut wake_list = [0u32; MAX_PENDING_REPLIES + MAX_ENDPOINTS];
    let mut wake_count = 0usize;

    unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);

        // 1. Mark all endpoints owned by dead_pid as dead & collect waiting receivers;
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
                // Wake any queued callers waiting on this endpoint
                while let Some(qm) = nx.endpoints[ep_id].pop() {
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

        // 2. Wake any callers whose pending reply was held by dead_pid (e.g., server crashed mid-request!),
        //    and reclaim any PendingReply slots whose caller was dead_pid (no slot leak on caller death).
        for slot in 0..MAX_PENDING_REPLIES {
            if nx.replies[slot].state != ReplyState::Empty
                && nx.replies[slot].caller_pid == dead_pid
            {
                nx.replies[slot] = PendingReply::empty();
            } else if nx.replies[slot].state == ReplyState::Waiting
                && nx.replies[slot].server_pid == dead_pid
            {
                nx.replies[slot].state = ReplyState::Done(E_PIPE);
                if wake_count < wake_list.len() {
                    wake_list[wake_count] = nx.replies[slot].caller_tid;
                    wake_count += 1;
                }
            }
        }

        // 3. Unregister all services owned by dead_pid so dead services cannot be discovered.
        for i in 0..MAX_SERVICES {
            if nx.services[i].used && nx.services[i].owner_pid == dead_pid {
                nx.services[i] = ServiceEntry::empty();
            }
        }

        // 4. Destroy dead_pid's CSpace.
        if let Some(ci) = nx.find_cspace(dead_pid) {
            nx.cspaces[ci] = CSpace::empty();
        }
    }

    if faulted {
        FAULT_CLEANUPS.fetch_add(1, Ordering::Relaxed);
    }

    irq_restore(daif);

    // Wake all affected IPC waiters with E_PIPE outside the lock.
    for i in 0..wake_count {
        let _ = wake_thread(wake_list[i], E_PIPE);
    }
}

/// Extended syscall handler plugged into `veltrix_syscall::set_ext_handler`.
pub fn handle_syscall(nr: u64, frame: &mut TrapFrame) -> Option<i64> {
    let res = match nr {
        SYS_EP_CREATE => sys_ep_create(),
        SYS_IPC_SEND => sys_ipc_send(frame.x[0] as u32, frame.x[1] as usize),
        SYS_IPC_RECV => sys_ipc_recv(frame.x[0] as u32, frame.x[1] as usize),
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
        _ => return None,
    };
    Some(res)
}

fn copy_msg_from_user(ptr: usize) -> Result<IpcMsg, i64> {
    let mut raw = [0u8; size_of::<IpcMsg>()];
    let ok = with_current_address_space(|sp| sp.copy_from_user(ptr, &mut raw));
    match ok {
        Some(Ok(())) => Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const IpcMsg) }),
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

fn copy_msg_to_user(ptr: usize, msg: &IpcMsg) -> Result<(), i64> {
    let raw = unsafe {
        core::slice::from_raw_parts(msg as *const IpcMsg as *const u8, size_of::<IpcMsg>())
    };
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

fn sys_ep_create() -> i64 {
    let pid = current_pid();
    let daif = irq_save();
    let res = unsafe {
        let nx = &mut *addr_of_mut!(NEXUS);
        let mut ep_slot = None;
        for i in 0..MAX_ENDPOINTS {
            if !nx.endpoints[i].used {
                let ep_gen = nx.next_gen;
                nx.next_gen = nx.next_gen.wrapping_add(1).max(1);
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
            KernelObject::Endpoint { id: ep_id, gen: ep_gen },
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
        // Strict monotonic attenuation: cannot amplify rights!
        if (new_rights & !entry.rights) != 0 {
            CAP_DENIES.fetch_add(1, Ordering::Relaxed);
            irq_restore(daif);
            return E_PERM;
        }
        match nx.cspaces[ci].alloc_cap(entry.obj, new_rights) {
            Some(h) => h as i64,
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
            if nx.cspaces[ci].remove(cap).is_some() {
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

fn extract_transfer_cap(nx: &NexusState, pid: u32, cap: u32) -> Result<Option<(KernelObject, u32)>, i64> {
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
    Ok(Some((entry.obj, entry.rights)))
}

fn sys_ipc_send(ep_cap: u32, msg_ptr: usize) -> i64 {
    let mut msg = match copy_msg_from_user(msg_ptr) {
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
        let KernelObject::Endpoint { id: ep_id, gen: ep_gen } = entry.obj else {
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
            let KernelObject::Endpoint { id: ep_id, gen: ep_gen } = entry.obj else {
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
                // Install transferred capability into receiver's CSpace if present.
                if let Some((obj, rights)) = qm.transferred {
                    if let Some(h) = nx.cspaces[ci].alloc_cap(obj, rights) {
                        qm.msg.cap = h;
                    } else {
                        qm.msg.cap = CAP_NONE;
                    }
                } else {
                    qm.msg.cap = CAP_NONE;
                }
                // Mint one-shot ReplyCap if this was a synchronous CALL.
                let reply_handle = if let Some((slot, gen)) = qm.reply_slot {
                    match nx.cspaces[ci].alloc_cap(KernelObject::Reply { slot, gen }, RIGHT_SEND) {
                        Some(h) => h as i64,
                        None => {
                            // Fail the caller cleanly if server CSpace is full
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
            if let Err(e) = copy_msg_to_user(out_ptr, &msg) {
                return e;
            }
            return reply_handle;
        }
        // Atomically block while IRQs are still masked (zero lost-wakeup window).
        let wake_res = block_current_locked(daif);
        if wake_res == E_PIPE {
            return E_PIPE;
        }
    }
}

fn sys_ipc_call(ep_cap: u32, req_ptr: usize, reply_ptr: usize) -> i64 {
    let mut msg = match copy_msg_from_user(req_ptr) {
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
        let KernelObject::Endpoint { id: ep_id, gen: ep_gen } = entry.obj else {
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
                let g = nx.next_gen;
                nx.next_gen = nx.next_gen.wrapping_add(1).max(1);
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

    // Wait until server replies OR server crashes/exits (E_PIPE).
    loop {
        let daif2 = irq_save();
        let done = unsafe {
            let nx = &mut *addr_of_mut!(NEXUS);
            if nx.replies[slot].gen != gen {
                Some((E_PIPE, IpcMsg::empty()))
            } else if let ReplyState::Done(status) = nx.replies[slot].state {
                let mut rmsg = nx.replies[slot].reply_msg;
                if status == E_OK {
                    if let Some((obj, rights)) = nx.replies[slot].transferred {
                        if let Some(ci) = nx.find_cspace(pid) {
                            rmsg.cap = nx.cspaces[ci].alloc_cap(obj, rights).unwrap_or(CAP_NONE);
                        }
                    } else {
                        rmsg.cap = CAP_NONE;
                    }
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
                if let Err(e) = copy_msg_to_user(reply_ptr, &rmsg) {
                    return e;
                }
            }
            return status;
        }
        let _ = block_current_locked(daif2);
    }
}

fn sys_ipc_reply(reply_cap: u32, reply_ptr: usize) -> i64 {
    let mut rmsg = match copy_msg_from_user(reply_ptr) {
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
        // Consume one-shot reply capability.
        let _ = nx.cspaces[ci].remove(reply_cap);

        if nx.replies[slot].state == ReplyState::Waiting && nx.replies[slot].gen == gen {
            nx.replies[slot].reply_msg = rmsg;
            nx.replies[slot].transferred = transferred;
            nx.replies[slot].state = ReplyState::Done(E_OK);
            wake_caller = Some(nx.replies[slot].caller_tid);
            IPC_REPLIES.fetch_add(1, Ordering::Relaxed);
            E_OK
        } else {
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
        let KernelObject::Endpoint { id: ep_id, gen: ep_gen } = entry.obj else {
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
            KernelObject::Endpoint { id: ep_id, gen: ep_gen },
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
