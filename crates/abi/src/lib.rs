#![no_std]

//! Veltrix Native kernel <-> userspace ABI (Life 0.0.3 & Nexus 0.0.4).

// ---- Life 0.0.3 core syscalls ----
pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_SLEEP_MS: u64 = 4;
pub const SYS_GETPID: u64 = 5;
pub const SYS_GETTID: u64 = 6;
pub const SYS_UPTIME_MS: u64 = 7;

// ---- Nexus 0.0.4 IPC, capability, and service syscalls ----
pub const SYS_EP_CREATE: u64 = 16;
pub const SYS_IPC_SEND: u64 = 17;
pub const SYS_IPC_RECV: u64 = 18;
pub const SYS_IPC_CALL: u64 = 19;
pub const SYS_IPC_REPLY: u64 = 20;
pub const SYS_CAP_DERIVE: u64 = 21;
pub const SYS_CAP_CLOSE: u64 = 22;
pub const SYS_SVC_REGISTER: u64 = 24;
pub const SYS_SVC_LOOKUP: u64 = 25;

// ---- Standard negative errno values ----
pub const E_OK: i64 = 0;
pub const E_NOSYS: i64 = -1;
pub const E_INVAL: i64 = -2;
pub const E_FAULT: i64 = -3;
pub const E_PERM: i64 = -4;
pub const E_NOMEM: i64 = -5;
pub const E_NOTFOUND: i64 = -6;
pub const E_AGAIN: i64 = -7;
pub const E_PIPE: i64 = -8;
pub const E_EXISTS: i64 = -9;
pub const E_BADCAP: i64 = -10;
pub const E_TIMEOUT: i64 = -11;

// ---- Capability rights bitmask (Nexus 0.0.4) ----
pub const RIGHT_SEND: u32 = 1 << 0;
pub const RIGHT_RECV: u32 = 1 << 1;
pub const RIGHT_GRANT: u32 = 1 << 2;
pub const RIGHT_CONSOLE: u32 = 1 << 3;
pub const RIGHT_SVC_REGISTER: u32 = 1 << 4;
pub const RIGHT_SVC_LOOKUP: u32 = 1 << 5;
pub const RIGHT_ALL: u32 =
    RIGHT_SEND | RIGHT_RECV | RIGHT_GRANT | RIGHT_CONSOLE | RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP;

pub const CAP_NONE: u32 = u32::MAX;

/// Fixed-size zero-allocation IPC message envelope passed across EL0 <-> EL1.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IpcMsg {
    /// Application-defined opcode / tag.
    pub tag: u64,
    /// Filled by kernel on receive: sender process ID.
    pub sender_pid: u32,
    /// Filled by kernel on receive: sender thread ID.
    pub sender_tid: u32,
    /// Optional capability handle transferred with message (`CAP_NONE` if none).
    pub cap: u32,
    /// Length of valid bytes in `data` (0..=48).
    pub len: u32,
    /// Inline payload bytes.
    pub data: [u8; 48],
}

impl IpcMsg {
    pub const fn empty() -> Self {
        Self {
            tag: 0,
            sender_pid: 0,
            sender_tid: 0,
            cap: CAP_NONE,
            len: 0,
            data: [0; 48],
        }
    }

    pub fn from_bytes(tag: u64, bytes: &[u8]) -> Self {
        let mut msg = Self::empty();
        msg.tag = tag;
        let n = bytes.len().min(msg.data.len());
        msg.len = n as u32;
        let mut i = 0;
        while i < n {
            msg.data[i] = bytes[i];
            i += 1;
        }
        msg
    }

    pub fn as_bytes(&self) -> &[u8] {
        let n = (self.len as usize).min(self.data.len());
        &self.data[..n]
    }
}
