#![no_std]

//! Veltrix Native kernel <-> userspace ABI (Life 0.0.3, Nexus 0.0.4, Foundation 0.0.5).

// ---- Life 0.0.3 core syscalls ----
pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_SLEEP_MS: u64 = 4;
pub const SYS_GETPID: u64 = 5;
pub const SYS_GETTID: u64 = 6;
pub const SYS_UPTIME_MS: u64 = 7;
pub const SYS_CONSOLE_READ: u64 = 8;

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

// ---- Foundation 0.0.5 V-SHM syscalls ----
pub const SYS_SHM_CREATE: u64 = 32;
pub const SYS_SHM_MAP: u64 = 33;
pub const SYS_SHM_UNMAP: u64 = 34;
pub const SYS_SHM_INFO: u64 = 35;

// ---- Foundation 0.0.5 VirtIO Block syscalls ----
pub const SYS_BLK_INFO: u64 = 40;
pub const SYS_BLK_READ: u64 = 41;
pub const SYS_BLK_WRITE: u64 = 42;

// ---- Foundation 0.0.5 Process / Loader / Telemetry syscalls ----
pub const SYS_PROC_SPAWN_SHM: u64 = 48;
pub const SYS_PROC_WAIT: u64 = 49;
pub const SYS_PROC_KILL: u64 = 50;
pub const SYS_SYSINFO: u64 = 51;

// ---- Awakening 0.1.0 VirtIO Network syscalls ----
pub const SYS_NET_INFO: u64 = 56;
pub const SYS_NET_TX: u64 = 57;
pub const SYS_NET_RX: u64 = 58;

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
pub const E_IO: i64 = -12;
pub const E_NOSPC: i64 = -13;
pub const E_BUSY: i64 = -14;
pub const E_OVERFLOW: i64 = -15;

// ---- Capability rights bitmask ----
pub const RIGHT_SEND: u32 = 1 << 0;
pub const RIGHT_RECV: u32 = 1 << 1;
pub const RIGHT_GRANT: u32 = 1 << 2;
pub const RIGHT_CONSOLE: u32 = 1 << 3;
pub const RIGHT_SVC_REGISTER: u32 = 1 << 4;
pub const RIGHT_SVC_LOOKUP: u32 = 1 << 5;
pub const RIGHT_SHM_READ: u32 = 1 << 6;
pub const RIGHT_SHM_WRITE: u32 = 1 << 7;
pub const RIGHT_BLK_READ: u32 = 1 << 8;
pub const RIGHT_BLK_WRITE: u32 = 1 << 9;
pub const RIGHT_PROC_SPAWN: u32 = 1 << 10;
pub const RIGHT_PROC_MANAGE: u32 = 1 << 11;
pub const RIGHT_NET_RX: u32 = 1 << 12;
pub const RIGHT_NET_TX: u32 = 1 << 13;

pub const RIGHT_ALL: u32 = RIGHT_SEND
    | RIGHT_RECV
    | RIGHT_GRANT
    | RIGHT_CONSOLE
    | RIGHT_SVC_REGISTER
    | RIGHT_SVC_LOOKUP
    | RIGHT_SHM_READ
    | RIGHT_SHM_WRITE
    | RIGHT_BLK_READ
    | RIGHT_BLK_WRITE
    | RIGHT_PROC_SPAWN
    | RIGHT_PROC_MANAGE
    | RIGHT_NET_RX
    | RIGHT_NET_TX;

pub const CAP_NONE: u32 = u32::MAX;

// ---- SHM map flags ----
pub const SHM_MAP_READ: u32 = 1 << 0;
pub const SHM_MAP_WRITE: u32 = 1 << 1;

// ---- Child grant bitmask for SYS_PROC_SPAWN_SHM ----
pub const SPAWN_GRANT_SVC_LOOKUP: u64 = 1 << 0;
pub const SPAWN_GRANT_SVC_REGISTER: u64 = 1 << 1;
pub const SPAWN_GRANT_CONSOLE: u64 = 1 << 2;
pub const SPAWN_GRANT_BLK0_RO: u64 = 1 << 3;
pub const SPAWN_GRANT_BLK1_RW: u64 = 1 << 4;
pub const SPAWN_GRANT_NET0: u64 = 1 << 5;

// ---- SYS_SYSINFO kinds ----
pub const SYSINFO_MEM: u64 = 1;
pub const SYSINFO_PROC: u64 = 2;
pub const SYSINFO_SERVICE: u64 = 3;
pub const SYSINFO_VERSION: u64 = 4;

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

/// Shared memory object metadata returned by `SYS_SHM_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ShmInfo {
    pub size_bytes: u64,
    pub num_pages: u32,
    pub rights: u32,
    pub map_count: u32,
    pub handle_refs: u32,
}

impl ShmInfo {
    pub const fn empty() -> Self {
        Self {
            size_bytes: 0,
            num_pages: 0,
            rights: 0,
            map_count: 0,
            handle_refs: 0,
        }
    }
}

/// Block device metadata returned by `SYS_BLK_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BlkInfo {
    pub capacity_sectors: u64,
    pub sector_size: u32,
    pub read_only: u32,
    pub device_id: u32,
    pub _pad: u32,
}

impl BlkInfo {
    pub const fn empty() -> Self {
        Self {
            capacity_sectors: 0,
            sector_size: 512,
            read_only: 0,
            device_id: 0,
            _pad: 0,
        }
    }
}

/// Live kernel memory statistics returned by `SYS_SYSINFO(SYSINFO_MEM, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemInfo {
    pub total_pages: u64,
    pub free_pages: u64,
    pub page_size: u64,
    pub shm_objects: u32,
    pub shm_pages: u32,
    pub active_procs: u32,
    pub active_threads: u32,
}

impl MemInfo {
    pub const fn empty() -> Self {
        Self {
            total_pages: 0,
            free_pages: 0,
            page_size: 4096,
            shm_objects: 0,
            shm_pages: 0,
            active_procs: 0,
            active_threads: 0,
        }
    }
}

/// Live process descriptor returned by `SYS_SYSINFO(SYSINFO_PROC, slot, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub state: u32, // 0=Empty, 1=Alive, 2=Exited, 3=Faulted
    pub is_kernel: u32,
    pub exit_code: i32,
    pub run_ticks: u64,
    pub name: [u8; 32],
}

impl ProcInfo {
    pub const fn empty() -> Self {
        Self {
            pid: 0,
            state: 0,
            is_kernel: 0,
            exit_code: 0,
            run_ticks: 0,
            name: [0; 32],
        }
    }
}

/// Live service descriptor returned by `SYS_SYSINFO(SYSINFO_SERVICE, slot, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SvcInfo {
    pub used: u32,
    pub owner_pid: u32,
    pub name_len: u32,
    pub _pad: u32,
    pub name: [u8; 32],
}

impl SvcInfo {
    pub const fn empty() -> Self {
        Self {
            used: 0,
            owner_pid: 0,
            name_len: 0,
            _pad: 0,
            name: [0; 32],
        }
    }
}

/// Kernel version descriptor returned by `SYS_SYSINFO(SYSINFO_VERSION, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VersionInfo {
    pub version: [u8; 16],
    pub codename: [u8; 16],
    pub arch: [u8; 16],
}

impl VersionInfo {
    pub const fn empty() -> Self {
        Self {
            version: [0; 16],
            codename: [0; 16],
            arch: [0; 16],
        }
    }
}

// ---- V-FS IPC protocol opcodes (userspace service "veltrix.vfs") ----
pub const VFS_OP_OPEN: u64 = 1;
pub const VFS_OP_READ_SHM: u64 = 2;
pub const VFS_OP_WRITE_SHM: u64 = 3;
pub const VFS_OP_SEEK: u64 = 4;
pub const VFS_OP_CLOSE: u64 = 5;
pub const VFS_OP_LISTDIR: u64 = 6;
pub const VFS_OP_CREATE: u64 = 7;
pub const VFS_OP_UNLINK: u64 = 8;
pub const VFS_OP_MKDIR: u64 = 9;
pub const VFS_OP_STAT: u64 = 10;
pub const VFS_OP_SYNC: u64 = 11;
pub const VFS_OP_VOLUME_INFO: u64 = 12;

pub const VFS_FLAG_FILE: u32 = 1 << 0;
pub const VFS_FLAG_DIR: u32 = 1 << 1;
pub const VFS_FLAG_EXEC: u32 = 1 << 2;
pub const VFS_FLAG_READONLY: u32 = 1 << 3;

// ---- V-Init IPC protocol opcodes (userspace service "veltrix.init") ----
pub const INIT_OP_STATUS: u64 = 1;
pub const INIT_OP_RUN_ELF: u64 = 2;
pub const INIT_OP_SVC_STATE: u64 = 3;
pub const INIT_OP_PING: u64 = 4;

// ---- Awakening 0.1.0 VirtIO Network metadata & IPC opcodes ("veltrix.net") ----
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub link_up: u16,
    pub mtu: u32,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl NetInfo {
    pub const fn empty() -> Self {
        Self {
            mac: [0; 6],
            link_up: 0,
            mtu: 1500,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }
}

pub const NET_OP_INFO: u64 = 1;       // returns "ip=... mac=... tx=... rx=..."
pub const NET_OP_PING: u64 = 2;       // payload: [ip0, ip1, ip2, ip3, seq_lo, seq_hi] -> reply rtt_ms
pub const NET_OP_UDP_ECHO: u64 = 3;   // payload: [ip0..4, port_be(2), data...] -> reply payload
pub const NET_OP_TCP_HTTP: u64 = 4;   // payload: [ip0..4, port_be(2), path...] -> reply via SHM cap or inline
pub const NET_OP_ARP_LIST: u64 = 5;   // returns ARP cache entries via SHM or inline
pub const NET_OP_SET_CFG: u64 = 6;    // payload: [ip0..4, gw0..4, mask0..4]
// UDP datagram sockets (Phase 4). Honest scope: unreliable datagrams, payload <= 41 bytes inline,
// NOT encrypted, NOT authenticated, NOT SMTP. Receive is serviced only while a UDP_RECV call is pending
// (svc_net is single-threaded and has no background pump).
pub const NET_OP_UDP_BIND: u64 = 7;   // [port_be(2)] -> data[0]=sock id (owner = kernel-verified sender pid)
pub const NET_OP_UDP_SENDTO: u64 = 8; // [sock, ip0..4, port_be(2), payload<=41]; 127.0.0.0/8 or own ip = in-stack loopback
pub const NET_OP_UDP_RECV: u64 = 9;   // [sock, timeout_ms_le(2)] -> [src_ip(4), src_port_be(2), payload<=42]; E_TIMEOUT
pub const NET_OP_UDP_CLOSE: u64 = 10; // [sock]
pub const NET_UDP_MAX_PAYLOAD: usize = 41;

// ---- Awakening 0.1.0 System Log & Diagnostics IPC opcodes ("veltrix.log") ----
pub const LOG_LEVEL_INFO: u8 = 1;
pub const LOG_LEVEL_WARN: u8 = 2;
pub const LOG_LEVEL_ERR: u8 = 3;

pub const LOG_OP_WRITE: u64 = 1;      // payload: [level: u8, text...]
pub const LOG_OP_DUMP_SHM: u64 = 2;   // cap=RW SHM -> fills ring log text, returns bytes written
pub const LOG_OP_STATS: u64 = 3;      // returns "entries=... info=... warn=... err=..."
pub const LOG_OP_PERSIST: u64 = 4;    // flushes log ring to /data/var/syslog.log via V-FS

/// Deterministic CRC32 (IEEE 802.3 polynomial 0xEDB88320) shared by host tools & V-FS.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        i += 1;
    }
    !crc
}

// ---- V-Mail native EL0 service protocol (userspace service "veltrix.vmail") ----
pub mod vmail_crypto;

pub const VMAIL_MAGIC: [u8; 4] = *b"VML1";
pub const VMAIL_VERSION: u32 = 1;

/// Explicit security/transport mode tags (never conflate local sealed envelopes with network TLS/HPKE).
pub const VMAIL_MODE_LOCAL_SEALED: u32 = 1; // Client-side Encrypt-then-MAC (SHA256-CTR + HMAC-SHA256), blind daemon
pub const VMAIL_MODE_TREATY_HPKE_MLS: u32 = 2; // Reserved (awaits VirtIO-Net + TCP/IP + CSPRNG + no_std HPKE/MLS)
pub const VMAIL_MODE_SMTP_TRANSPORT: u32 = 3; // Reserved (awaits VirtIO-Net + TCP/IP + TLS)

pub const VMAIL_OP_STATUS: u64 = 1;
pub const VMAIL_OP_REGISTER_BOX: u64 = 2;
pub const VMAIL_OP_AUTH_BOX: u64 = 3;
pub const VMAIL_OP_SEND_SHM: u64 = 4;
pub const VMAIL_OP_LIST: u64 = 5;
pub const VMAIL_OP_READ_SHM: u64 = 6;
pub const VMAIL_OP_DELETE: u64 = 7;
pub const VMAIL_OP_LOGOUT: u64 = 8;

pub const VMAIL_FLAG_SEALED: u32 = 1 << 0;
pub const VMAIL_FLAG_OFFLINE_LOCAL: u32 = 1 << 1;

pub const VMAIL_MAX_ID_LEN: usize = 24;
pub const VMAIL_MAX_SUBJECT_LEN: usize = 64;
pub const VMAIL_MAX_BODY_LEN: usize = 2048;
pub const VMAIL_MAX_CIPHER_LEN: usize = 2 + VMAIL_MAX_SUBJECT_LEN + VMAIL_MAX_BODY_LEN;
pub const VMAIL_MAX_ENVELOPE_LEN: usize = VmailEnvelopeHeader::SIZE + VMAIL_MAX_CIPHER_LEN;

/// Fixed 136-byte sealed V-Mail envelope header (stored on VFS `/data/vmail/m_XXXX.vml`).
/// `svc_vmail` routes strictly on `sender`/`recipient` and NEVER possesses decryption keys.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailEnvelopeHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub msg_id: u32,
    pub security_mode: u32,
    pub timestamp_ms: u64,
    pub sender: [u8; VMAIL_MAX_ID_LEN],
    pub recipient: [u8; VMAIL_MAX_ID_LEN],
    pub cipher_len: u32,
    pub flags: u32,
    pub nonce: [u8; 16],
    pub auth_tag: [u8; 32],
    pub envelope_crc32: u32,
    pub _pad: u32,
}

impl VmailEnvelopeHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            magic: VMAIL_MAGIC,
            version: VMAIL_VERSION,
            msg_id: 0,
            security_mode: VMAIL_MODE_LOCAL_SEALED,
            timestamp_ms: 0,
            sender: [0; VMAIL_MAX_ID_LEN],
            recipient: [0; VMAIL_MAX_ID_LEN],
            cipher_len: 0,
            flags: VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL,
            nonce: [0; 16],
            auth_tag: [0; 32],
            envelope_crc32: 0,
            _pad: 0,
        }
    }
}

/// Auth / mailbox registration payload transferred via V-SHM to `"veltrix.vmail"`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailAuthPayload {
    pub mailbox: [u8; VMAIL_MAX_ID_LEN],
    pub mailbox_len: u32,
    pub _pad: u32,
    pub token: [u8; 32], // auth_verifier (for REGISTER_BOX) or auth_secret (for AUTH_BOX)
}

impl VmailAuthPayload {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            mailbox: [0; VMAIL_MAX_ID_LEN],
            mailbox_len: 0,
            _pad: 0,
            token: [0; 32],
        }
    }
}

/// Live status summary returned inline by `VMAIL_OP_STATUS` (32 bytes, fits in `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailStatus {
    pub msg_count: u32,
    pub box_count: u32,
    pub next_msg_id: u32,
    pub security_mode: u32,
    pub storage_ok: u32,
    pub network_online: u32, // Always 0 on Foundation 0.0.5 (honest local-only boundary)
    pub owner_pid: u32,
    pub _pad: u32,
}

impl VmailStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            msg_count: 0,
            box_count: 0,
            next_msg_id: 1,
            security_mode: VMAIL_MODE_LOCAL_SEALED,
            storage_ok: 0,
            network_online: 0,
            owner_pid: 0,
            _pad: 0,
        }
    }
}

