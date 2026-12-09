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
pub const SYS_IPC_TRY_RECV: u64 = 23;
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
/// Durable commit barrier on a block capability (`VIRTIO_BLK_T_FLUSH` when negotiated).
pub const SYS_BLK_FLUSH: u64 = 43;

// ---- Foundation 0.0.5 Process / Loader / Telemetry syscalls ----
pub const SYS_PROC_SPAWN_SHM: u64 = 48;
pub const SYS_PROC_WAIT: u64 = 49;
pub const SYS_PROC_KILL: u64 = 50;
pub const SYS_SYSINFO: u64 = 51;

// ---- Awakening 0.1.0 + Network Foundation 0.1.0 VirtIO Network & Secure RNG syscalls ----
pub const SYS_NET_INFO: u64 = 56;
pub const SYS_NET_TX: u64 = 57;
pub const SYS_NET_RX: u64 = 58;
pub const SYS_NET_RESET: u64 = 59;
pub const SYS_GETRANDOM: u64 = 60;
pub const SYS_RNG_INFO: u64 = 61;

// ---- Genesis Day 0.2.0: Display, VirtIO-Input, Hardware RTC, PSCI Power & GUI TTY ----
pub const SYS_FB_INFO: u64 = 62;
pub const SYS_FB_MAP: u64 = 63;
pub const SYS_FB_FLUSH: u64 = 64;
pub const SYS_INPUT_POLL: u64 = 65;
pub const SYS_RTC_READ: u64 = 66;
pub const SYS_POWER: u64 = 67;
pub const SYS_TTY_CTL: u64 = 68;

// ---- Horizon 0.3.0: Native VirtIO-Sound Audio syscalls ----
pub const SYS_AUDIO_INFO: u64 = 69;
pub const SYS_AUDIO_CTL: u64 = 70;
pub const SYS_AUDIO_WRITE: u64 = 71;
pub const SYS_AUDIO_READ: u64 = 72;
/// Test-only: the next spawned process may reuse a pid that is no longer alive.
pub const SYS_PID_REUSE: u64 = 73;
/// Map anonymous, non-executable user pages. Argument is the length in bytes.
pub const SYS_ANON_MAP: u64 = 74;
/// Unmap a range previously returned by `SYS_ANON_MAP`.
pub const SYS_ANON_UNMAP: u64 = 75;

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
pub const RIGHT_DISPLAY: u32 = 1 << 14;
pub const RIGHT_POWER: u32 = 1 << 15;
pub const RIGHT_AUDIO: u32 = 1 << 16;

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
    | RIGHT_NET_TX
    | RIGHT_DISPLAY
    | RIGHT_POWER
    | RIGHT_AUDIO;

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
pub const SPAWN_GRANT_DISPLAY: u64 = 1 << 6;
pub const SPAWN_GRANT_POWER: u64 = 1 << 7;
pub const SPAWN_GRANT_AUDIO: u64 = 1 << 8;

// ---- SYS_SYSINFO kinds ----
pub const SYSINFO_MEM: u64 = 1;
pub const SYSINFO_PROC: u64 = 2;
pub const SYSINFO_SERVICE: u64 = 3;
pub const SYSINFO_VERSION: u64 = 4;
pub const SYSINFO_HEAP: u64 = 5;
pub const SYSINFO_KERNEL_STATS: u64 = 6;
/// Counts only. Requires ConsoleAuthority. Does not return names, keys, or peer addresses.
pub const SYSINFO_RESOURCES: u64 = 7;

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

/// Live kernel heap telemetry returned by `SYS_SYSINFO(SYSINFO_HEAP, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HeapInfo {
    pub live_bytes: u64,
    pub peak_bytes: u64,
    pub pages_held: u64,
    pub pages_reclaimed: u64,
    pub alloc_ops: u64,
    pub free_ops: u64,
    pub coalesces: u64,
    pub ooms: u64,
}

impl HeapInfo {
    pub const fn empty() -> Self {
        Self {
            live_bytes: 0,
            peak_bytes: 0,
            pages_held: 0,
            pages_reclaimed: 0,
            alloc_ops: 0,
            free_ops: 0,
            coalesces: 0,
            ooms: 0,
        }
    }
}

/// Live kernel subsystem & SMP honesty telemetry returned by `SYS_SYSINFO(SYSINFO_KERNEL_STATS, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelStatsInfo {
    pub active_cores: u32,
    pub smp_enabled: u32,
    pub pt_pages_alloc: u64,
    pub pt_pages_reclaimed: u64,
    pub ipc_calls: u64,
    pub cap_denies: u64,
    pub fault_cleanups: u64,
    pub shm_created: u64,
    pub shm_reclaimed: u64,
}

impl KernelStatsInfo {
    pub const fn empty() -> Self {
        Self {
            active_cores: 1,
            smp_enabled: 0,
            pt_pages_alloc: 0,
            pt_pages_reclaimed: 0,
            ipc_calls: 0,
            cap_denies: 0,
            fault_cleanups: 0,
            shm_created: 0,
            shm_reclaimed: 0,
        }
    }
}

/// Live resource counts returned by `SYS_SYSINFO(SYSINFO_RESOURCES, ...)`.
/// Network peers and file names are intentionally absent.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ResourceInfo {
    pub capabilities: u32,
    pub ipc_endpoints: u32,
    pub ipc_replies: u32,
    pub shm_objects: u32,
    pub processes: u32,
    pub threads: u32,
}

impl ResourceInfo {
    pub const fn empty() -> Self {
        Self {
            capabilities: 0,
            ipc_endpoints: 0,
            ipc_replies: 0,
            shm_objects: 0,
            processes: 0,
            threads: 0,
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
pub const INIT_OP_SPAWN_ELF: u64 = 5;
pub const INIT_OP_WAIT_CHILD: u64 = 6;
pub const INIT_OP_KILL_PID: u64 = 7;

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

// ---- VOS Network Foundation 0.1.0: Non-blocking, Generation-Hardened Socket, V-SHM & TCP ABI ----
pub const NET_PROTO_UDP: u8 = 1;
pub const NET_PROTO_TCP: u8 = 2;

pub const NET_SHUT_RD: u8 = 1;
pub const NET_SHUT_WR: u8 = 2;
pub const NET_SHUT_RDWR: u8 = 3;

pub const NET_EV_READABLE: u32 = 1 << 0;
pub const NET_EV_WRITABLE: u32 = 1 << 1;
pub const NET_EV_ACCEPT: u32 = 1 << 2;
pub const NET_EV_CONNECTED: u32 = 1 << 3;
pub const NET_EV_EOF: u32 = 1 << 4;
pub const NET_EV_ERR: u32 = 1 << 5;

/// Explicit protocol & buffer capacity boundaries (never conflate SHM size with single-packet UDP MTU).
pub const NET_IPC_INLINE_MAX: usize = 48;
pub const NET_ETH_MTU: usize = 1500;
/// Maximum unfragmented IPv4 UDP datagram payload: 1500 (MTU) - 20 (IPv4) - 8 (UDP).
pub const NET_UDP_MAX_DGRAM_MTU: usize = 1472;
/// Standard IPv4 TCP Maximum Segment Size over 1500-byte Ethernet MTU: 1500 - 20 - 20.
pub const NET_TCP_MSS: usize = 1460;
/// Maximum single V-SHM transfer window per IPC call.
pub const NET_SHM_MAX_TRANSFER: usize = 65536;

/// Generation-hardened socket API opcodes (`handle: u64 = (gen << 8) | slot`).
pub const NET_OP_SOCK_CREATE: u64 = 11;  // [proto: u8] -> [handle: u64]
pub const NET_OP_SOCK_BIND: u64 = 12;    // [handle: u64, ip: 4B, port_be: 2B] -> [bound_port_be: 2B]
pub const NET_OP_SOCK_CLOSE: u64 = 13;   // [handle: u64] -> E_OK
pub const NET_OP_SOCK_POLL: u64 = 14;    // [handle: u64, want_ev: u32, timeout_ms_le: u16] -> [ev: u32]
pub const NET_OP_SOCK_CANCEL: u64 = 15;  // [handle: u64] -> cancels pending waiter(s) on socket
pub const NET_OP_SOCK_STATS: u64 = 16;   // [handle: u64 (0=global)] -> NetDaemonStats (48B)
pub const NET_OP_UDP_SEND_SHM: u64 = 17; // [handle: u64, ip: 4B, port_be: 2B, off: u32, len: u32] + cap=SHM(R)
pub const NET_OP_UDP_RECV_SHM: u64 = 18; // [handle: u64, off: u32, max_len: u32, tmo_le: u16] + cap=SHM(RW) -> [ip:4B, port_be:2B, len:u32, orig_len:u32]
pub const NET_OP_TCP_LISTEN: u64 = 19;   // [handle: u64, backlog: u8] -> E_OK
pub const NET_OP_TCP_ACCEPT: u64 = 20;   // [handle: u64, tmo_le: u16] -> [child_handle: u64, peer_ip: 4B, peer_port_be: 2B]
pub const NET_OP_TCP_CONNECT: u64 = 21;  // [handle: u64, dst_ip: 4B, dst_port_be: 2B, tmo_le: u16] -> E_OK
pub const NET_OP_TCP_SEND_SHM: u64 = 22; // [handle: u64, off: u32, len: u32, tmo_le: u16] + cap=SHM(R) -> [sent: u32]
pub const NET_OP_TCP_RECV_SHM: u64 = 23; // [handle: u64, off: u32, max_len: u32, tmo_le: u16] + cap=SHM(RW) -> [recv: u32]
pub const NET_OP_TCP_SHUTDOWN: u64 = 24; // [handle: u64, how: u8] -> E_OK
pub const NET_OP_NIC_RESET: u64 = 25;    // [] -> [reset_count: u32, link_up: u32]
pub const NET_OP_CAPS: u64 = 26;         // [] -> NetCaps (32B)
/// [] -> [caller socket slots: u32 LE, caller waiters: u32 LE]. Includes closing TCP slots.
pub const NET_OP_CALLER_USAGE: u64 = 27;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetCaps {
    pub ipc_inline_max: u32,
    pub eth_mtu: u32,
    pub udp_max_dgram: u32,
    pub tcp_mss: u32,
    pub shm_max_transfer: u32,
    pub max_sockets: u32,
    pub per_pid_quota: u32,
    pub flags: u32, // bit0=nonblock_loop, bit1=gen_handles, bit2=udp_shm, bit3=tcp_server
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetDaemonStats {
    pub active_sockets: u32,
    pub active_waiters: u32,
    pub dead_pid_reclaims: u32,
    pub nic_resets: u32,
    pub rx_frames: u32,
    pub tx_frames: u32,
    pub bad_packets: u32,
    pub udp_rx: u32,
    pub udp_tx: u32,
    pub tcp_rx_segs: u32,
    pub tcp_tx_segs: u32,
    pub tcp_retrans: u32,
}

impl NetDaemonStats {
    pub const fn empty() -> Self {
        Self {
            active_sockets: 0,
            active_waiters: 0,
            dead_pid_reclaims: 0,
            nic_resets: 0,
            rx_frames: 0,
            tx_frames: 0,
            bad_packets: 0,
            udp_rx: 0,
            udp_tx: 0,
            tcp_rx_segs: 0,
            tcp_tx_segs: 0,
            tcp_retrans: 0,
        }
    }
}

// ---- Secure CSPRNG metadata (`SYS_RNG_INFO` / `SYS_GETRANDOM`) ----
pub const RNG_SRC_ARM64_RNDR: u32 = 1 << 0;
pub const RNG_SRC_VIRTIO_RNG: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RngInfo {
    pub seeded: u32,
    pub hw_sources: u32,
    pub bytes_generated: u64,
    pub reseed_count: u64,
    pub health_failures: u64,
}

impl RngInfo {
    pub const fn empty() -> Self {
        Self {
            seeded: 0,
            hw_sources: 0,
            bytes_generated: 0,
            reseed_count: 0,
            health_failures: 0,
        }
    }
}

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
pub const VMAIL_MODE_TREATY_HPKE_MLS: u32 = 2; // Client-side HPKE 1:1 (HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305); MLS group still sidecar-only
pub const VMAIL_MODE_SMTP_TRANSPORT: u32 = 3; // Reserved (awaits VirtIO-Net + TCP/IP + TLS)

/// Blind-daemon opaque sealed modes: store/route by header+CRC only; never decrypt.
#[inline]
pub const fn vmail_mode_is_opaque_sealed(mode: u32) -> bool {
    mode == VMAIL_MODE_LOCAL_SEALED || mode == VMAIL_MODE_TREATY_HPKE_MLS
}

pub const VMAIL_OP_STATUS: u64 = 1;
pub const VMAIL_OP_REGISTER_BOX: u64 = 2;
pub const VMAIL_OP_AUTH_BOX: u64 = 3;
pub const VMAIL_OP_SEND_SHM: u64 = 4;
pub const VMAIL_OP_LIST: u64 = 5;
pub const VMAIL_OP_READ_SHM: u64 = 6;
pub const VMAIL_OP_DELETE: u64 = 7;
pub const VMAIL_OP_LOGOUT: u64 = 8;
/// Experimental V-Mail network transport adapter opcodes (Task 7).
/// STRICT POLICY: plaintext UDP/TCP modes ONLY accept synthetic test frames (`VMAIL_SYNTH_MAGIC`)
/// and REFUSE real user mail, credentials, or private keys. TLS / Federation / SMTP return E_NOSYS.
pub const VMAIL_OP_NET_INFO: u64 = 9;          // [] -> VmailNetInfo (24B)
pub const VMAIL_OP_NET_SYNTH_SEND: u64 = 10;   // [transport: u8, ip: 4B, port_be: 2B, len: u32] + cap=SHM(R)
pub const VMAIL_OP_NET_SYNTH_RECV: u64 = 11;   // [transport: u8, port_be: 2B, tmo_le: u16] + cap=SHM(RW) -> [len: u32]

/// Native TLS 1.3 peer-to-peer V-Mail transport opcodes (Task 6).
/// Payload may be `VMAIL_MODE_LOCAL_SEALED` (passphrase EtM) or `VMAIL_MODE_TREATY_HPKE_MLS`
/// (client HPKE 1:1). Transport is authenticated TLS 1.3 via `svc_vmail_net`.
/// Group MLS remains sidecar-only (`E_NOSYS` at V-Mail daemon).
pub const VMAIL_OP_PEER_SEND_SHM: u64 = 12;        // [len: u32] + cap=SHM(R: VmailPeerJobHeader + VML1) -> [job_id: u32]
pub const VMAIL_OP_PEER_OUTBOX_STAT: u64 = 13;     // [] -> 28B [pending, delivered=REMOTE_PERSISTED, failed_perm, tls_online, tx_bytes, rx_bytes, tls_rejects]
pub const VMAIL_OP_PEER_QUEUE_PULL: u64 = 14;      // [max_len: u32] + cap=SHM(RW) -> [total_len: u32] (svc_vmail_net ONLY)
/// Transport/queue accept only (CURSUS / VRT-DEF-012). Does NOT remove the durable outbox job.
pub const VMAIL_OP_PEER_QUEUE_ACK: u64 = 15;       // [job_id: u32, remote_msg_id: u32, bytes_tx: u32] -> REMOTE_ACCEPTED
pub const VMAIL_OP_PEER_QUEUE_NACK: u64 = 16;      // [job_id: u32, err_i32: u32, is_tls_reject: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_DELIVER_INBOUND: u64 = 17; // [len: u32, bytes_rx: u32] + cap=SHM(R: VML1) -> [msg_id: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_OUTBOX_LIST: u64 = 18;     // [idx: u32] -> [job_id, attempts, peer_ip, peer_port, sni_len, sni[..24]]
pub const VMAIL_OP_PEER_TLS_REJECT: u64 = 19;      // [dir: u32, err_i32: u32] (svc_vmail_net ONLY: records TLS rejection metric)
/// Durable remote persistence receipt (proto v1). Removes outbox job only after validation.
pub const VMAIL_OP_PEER_PERSIST_ACK: u64 = 30; // [len:u32] + SHM(R: VmailDurableAck) (svc_vmail_net ONLY)
/// Extended delivery counters (32B). Additive; does not replace PEER_OUTBOX_STAT.
pub const VMAIL_OP_PEER_DELIVERY_STAT: u64 = 31; // [] -> VmailDeliveryStats
/// Owner cancel of a queued/retry job (session required).
pub const VMAIL_OP_PEER_CANCEL: u64 = 32; // [job_id:u32]
/// Seal receipt MAC with node secret into SHM(RW: VmailDurableAck). svc_vmail_net ONLY.
pub const VMAIL_OP_PEER_SEAL_RECEIPT: u64 = 35; // [len:u32] + SHM(RW: VmailDurableAck)
/// CIVITAS U1: mark message read/unread. data=[msg_id:u32, read_flag:u32] (1=read, 0=unread)
pub const VMAIL_OP_MARK_READ: u64 = 33;
/// CIVITAS U1: set conversation id. data=[msg_id:u32, conversation_id:u32]
pub const VMAIL_OP_SET_CONVERSATION: u64 = 34;

/// Public HPKE key directory (X25519 raw 32-byte public keys only; private keys never accepted).
pub const VMAIL_OP_SET_HPKE_PK: u64 = 20; // session required; data[0..32]=pk -> E_OK
pub const VMAIL_OP_GET_HPKE_PK: u64 = 21; // [name_len:u32][name..] -> [pk:32] (public; no auth)

/// Opaque client-wrapped HPKE secret blob (`VMAIL_SK_WRAP_LEN` bytes). Daemon stores blindly.
pub const VMAIL_OP_SET_SK_WRAP: u64 = 22; // session + SHM(R: wrap) -> E_OK
pub const VMAIL_OP_GET_SK_WRAP: u64 = 23; // session + SHM(RW) -> [len:u32] + wrap bytes

pub const VMAIL_NET_OP_STATUS: u64 = 1;            // [] -> VmailNetDaemonStatus (32B)
pub const VMAIL_NET_OP_FLUSH: u64 = 2;             // [] -> triggers immediate outbox pump
pub const VMAIL_PEER_DEFAULT_PORT: u16 = 7525;

pub const VMAIL_TRANSPORT_LOCAL_OFFLINE: u8 = 0;
pub const VMAIL_TRANSPORT_EXP_UDP: u8 = 1;
pub const VMAIL_TRANSPORT_EXP_TCP: u8 = 2;
pub const VMAIL_TRANSPORT_TLS: u8 = 3;         // Reserved on SYNTH path -> E_NOSYS
pub const VMAIL_TRANSPORT_FEDERATION: u8 = 4;  // Reserved -> E_NOSYS

/// Mandatory magic header for synthetic plaintext transport tests (prevents real user mail over plaintext).
pub const VMAIL_SYNTH_MAGIC: [u8; 8] = *b"VMSYNTH1";

/// Inline V-Mail Public/Private domain separation + folder & contacts/devices opcodes (Horizon 0.3.0).
pub const VMAIL_OP_CONTACTS: u64 = 24;       // SHM(RW: "list" | "add|name|pk_b64|fp" | "del|name")
pub const VMAIL_OP_VERIFY_CONTACT: u64 = 25; // SHM(RW: "name|verified_flag|fp")
pub const VMAIL_OP_DEVICES: u64 = 26;        // SHM(RW: "list" | "auth|dev_id|label" | "revoke|dev_id")
pub const VMAIL_OP_SEARCH: u64 = 27;         // SHM(RW: "[folder|]query") -> matching rows
pub const VMAIL_OP_MOVE_FOLDER: u64 = 28;    // data=[msg_id:u32, folder:u32]

/// Replace the sender's existing draft (or send it) using its current nonce as a revision.
pub const VMAIL_OP_COMMIT_DRAFT: u64 = 29; // [len:u32, id:u32, old_nonce:16] + sealed envelope SHM
/// Draft recipient field is stored inside the encrypted message, addressed to its author.
pub const VMAIL_FLAG_DRAFT_RECIPIENT: u32 = 1 << 4;
pub const VMAIL_FLAG_SEALED: u32 = 1 << 0;
pub const VMAIL_FLAG_OFFLINE_LOCAL: u32 = 1 << 1;
pub const VMAIL_FLAG_TLS_PEER: u32 = 1 << 2;
pub const VMAIL_FLAG_HAS_ATTACHMENT: u32 = 1 << 3;
pub const VMAIL_FLAG_FOLDER_SHIFT: u32 = 8;
/// Widened to 3 bits for Trash (CIVITAS U1). Legacy 2-bit folders 0..3 remain compatible.
pub const VMAIL_FLAG_FOLDER_MASK: u32 = 0x7 << VMAIL_FLAG_FOLDER_SHIFT;
pub const VMAIL_FOLDER_INBOX: u32 = 0;
pub const VMAIL_FOLDER_SENT: u32 = 1;
pub const VMAIL_FOLDER_DRAFTS: u32 = 2;
pub const VMAIL_FOLDER_ARCHIVE: u32 = 3;
pub const VMAIL_FOLDER_TRASH: u32 = 4;
pub const VMAIL_FOLDER_MAX: u32 = VMAIL_FOLDER_TRASH;

pub const fn vmail_folder_get(flags: u32) -> u32 {
    (flags & VMAIL_FLAG_FOLDER_MASK) >> VMAIL_FLAG_FOLDER_SHIFT
}

pub const fn vmail_folder_set(flags: u32, folder: u32) -> u32 {
    (flags & !VMAIL_FLAG_FOLDER_MASK) | ((folder & 0x7) << VMAIL_FLAG_FOLDER_SHIFT)
}
pub const VMAIL_MAX_SNI_LEN: usize = 64;

/// CURSUS delivery proto version carried in durable ack / job flags negotiation.
pub const VMAIL_DELIVERY_PROTO_V1: u32 = 1;
/// FIDES EPISTULAE: content-bound persist_tx_id + authenticated receipt MAC.
pub const VMAIL_DELIVERY_PROTO_V2: u32 = 2;

/// Delivery state stored in `VmailPeerJobHeader.flags` bits [23:16].
/// Transport ACK (`VMAIL_OP_PEER_QUEUE_ACK`) may advance at most to `REMOTE_ACCEPTED`.
/// `REMOTE_SYNCED` = explicit D2 block-accept receipt (NOT media D3); outbox retained.
/// Only a validated persist ack with `durability_grade >= D3` may reach `REMOTE_PERSISTED` and retire.
pub const VMAIL_DELIVERY_STATE_SHIFT: u32 = 16;
pub const VMAIL_DELIVERY_STATE_MASK: u32 = 0xFF << VMAIL_DELIVERY_STATE_SHIFT;
pub const VMAIL_DELIVERY_LOCAL_PERSISTED: u32 = 1;
pub const VMAIL_DELIVERY_QUEUED: u32 = 2;
pub const VMAIL_DELIVERY_TRANSMITTING: u32 = 3;
pub const VMAIL_DELIVERY_REMOTE_ACCEPTED: u32 = 4;
pub const VMAIL_DELIVERY_REMOTE_PERSISTED: u32 = 5;
pub const VMAIL_DELIVERY_RETRY_WAIT: u32 = 6;
pub const VMAIL_DELIVERY_FAILED: u32 = 7;
pub const VMAIL_DELIVERY_EXPIRED: u32 = 8;
pub const VMAIL_DELIVERY_CANCELLED: u32 = 9;
/// DEPENDENTIA: remote confirmed at durability D2 (blk accept). Not D3/D4. Do not wipe outbox.
pub const VMAIL_DELIVERY_REMOTE_SYNCED: u32 = 10;

/// Explicit durability grades for `VmailDurableAck.durability_grade` (V-Mail protocol; not SYS ABI).
pub const VMAIL_DURABILITY_UNSPECIFIED: u32 = 0;
pub const VMAIL_DURABILITY_D0_MEMORY: u32 = 1;
pub const VMAIL_DURABILITY_D1_FS_ACCEPT: u32 = 2;
pub const VMAIL_DURABILITY_D2_BLK_ACCEPT: u32 = 3;
pub const VMAIL_DURABILITY_D3_FLUSH_COMMIT: u32 = 4;
pub const VMAIL_DURABILITY_D4_FAULT_RECOVERED: u32 = 5;
/// After REQ-VOS-STORAGE-DURABILITY-001: vfs_sync → ordered metadata + `blk_flush`.
/// D3 = device FLUSH returned OK — **not** D4 guest power-loss proof.
pub const VMAIL_NATIVE_CLAIMABLE_DURABILITY: u32 = VMAIL_DURABILITY_D3_FLUSH_COMMIT;
/// Outbox wipe / REMOTE_PERSISTED requires at least this grade (no silent overclaim).
pub const VMAIL_OUTBOX_CLEAR_MIN_DURABILITY: u32 = VMAIL_DURABILITY_D3_FLUSH_COMMIT;
/// Success return from PEER_PERSIST_ACK when job retained at REMOTE_SYNCED (not wiped).
pub const VMAIL_RC_REMOTE_SYNCED: i64 = 1;

/// Read/seen is independent of delivery state (message flag; UI wiring deferred).
pub const VMAIL_FLAG_READ: u32 = 1 << 5;

/// Default outbox TTL (ms). Expired jobs move to FAILED/EXPIRED isolation.
pub const VMAIL_OUTBOX_TTL_MS: u64 = 86_400_000; // 24h

pub const fn vmail_delivery_state_get(flags: u32) -> u32 {
    (flags & VMAIL_DELIVERY_STATE_MASK) >> VMAIL_DELIVERY_STATE_SHIFT
}

pub const fn vmail_delivery_state_set(flags: u32, state: u32) -> u32 {
    (flags & !VMAIL_DELIVERY_STATE_MASK) | ((state & 0xFF) << VMAIL_DELIVERY_STATE_SHIFT)
}

pub const VMAIL_MAX_ID_LEN: usize = 24;
pub const VMAIL_MAX_SUBJECT_LEN: usize = 64;
pub const VMAIL_MAX_BODY_LEN: usize = 2048;
/// ChaCha20-Poly1305 tag overhead for `VMAIL_MODE_TREATY_HPKE_MLS` ciphertext.
pub const VMAIL_HPKE_AEAD_TAG_LEN: usize = 16;
/// Upper bound covers LOCAL_SEALED plaintext and HPKE ciphertext (`plain + AEAD tag`).
pub const VMAIL_MAX_CIPHER_LEN: usize =
    2 + VMAIL_MAX_SUBJECT_LEN + VMAIL_MAX_BODY_LEN + VMAIL_HPKE_AEAD_TAG_LEN;
pub const VMAIL_MAX_ENVELOPE_LEN: usize = VmailEnvelopeHeader::SIZE + VMAIL_MAX_CIPHER_LEN;
/// HPKE encapsulated key length (X25519); stored as `nonce[16] || auth_tag[0..16]`.
pub const VMAIL_HPKE_ENC_LEN: usize = 32;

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
    /// Stable conversation/thread id (0 = unset; servers may default to msg_id).
    /// Reuses the former `_pad` slot — layout size unchanged.
    pub conversation_id: u32,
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
            conversation_id: 0,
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

/// Header describing a queued or active peer-to-peer V-Mail delivery job over TLS 1.3 (96 bytes).
/// Stored at the beginning of a V-SHM buffer followed immediately by `env_len` bytes of `VML1`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailPeerJobHeader {
    pub job_id: u32,
    pub attempts: u32,
    pub next_retry_ms: u64,
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
    pub sni_len: u16,
    pub env_len: u32,
    pub flags: u32,
    pub sni: [u8; VMAIL_MAX_SNI_LEN],
}

impl VmailPeerJobHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            job_id: 0,
            attempts: 0,
            next_retry_ms: 0,
            peer_ip: [0; 4],
            peer_port: 0,
            sni_len: 0,
            env_len: 0,
            flags: 0,
            sni: [0; VMAIL_MAX_SNI_LEN],
        }
    }
}

pub const VMAIL_MAX_PEER_JOB_LEN: usize = VmailPeerJobHeader::SIZE + VMAIL_MAX_ENVELOPE_LEN;

/// Inline 28-byte summary returned by `VMAIL_OP_PEER_OUTBOX_STAT`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailPeerStats {
    pub pending: u32,
    pub delivered: u32,
    pub failed_perm: u32,
    pub tls_online: u32,
    pub tx_bytes: u32,
    pub rx_bytes: u32,
    pub tls_rejects: u32,
}

impl VmailPeerStats {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            pending: 0,
            delivered: 0,
            failed_perm: 0,
            tls_online: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tls_rejects: 0,
        }
    }
}

/// Durable persistence receipt (CURSUS/FIDES/DEPENDENTIA). Bound to job + envelope digest.
/// Wire/IPC via SHM for `VMAIL_OP_PEER_PERSIST_ACK`.
/// FIDES: `persist_tx_id` MUST be `vmail_persist_tx_id(...)` — never uptime.
/// DEPENDENTIA: `durability_grade` is mandatory for v2 — no silent D3. Grade binds into auth_mac.
/// VMOK / VirtIO T_OUT alone must never be advertised as D3/D4.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailDurableAck {
    pub magic: [u8; 4],
    pub proto_ver: u32,
    pub job_id: u32,
    pub remote_msg_id: u32,
    pub persist_tx_id: u64,
    pub content_digest: [u8; 32],
    pub sender: [u8; VMAIL_MAX_ID_LEN],
    pub recipient: [u8; VMAIL_MAX_ID_LEN],
    /// Explicit durability grade (`VMAIL_DURABILITY_D*`). 0 = unspecified → reject for outbox clear.
    pub durability_grade: u32,
    /// FIDES receipt MAC (`vmail_receipt_mac`); all-zero means unauthenticated (proto v1 only).
    pub auth_mac: [u8; 32],
}

impl VmailDurableAck {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const MAGIC: [u8; 4] = *b"VMPA";

    pub const fn empty() -> Self {
        Self {
            magic: Self::MAGIC,
            proto_ver: VMAIL_DELIVERY_PROTO_V1,
            job_id: 0,
            remote_msg_id: 0,
            persist_tx_id: 0,
            content_digest: [0; 32],
            sender: [0; VMAIL_MAX_ID_LEN],
            recipient: [0; VMAIL_MAX_ID_LEN],
            durability_grade: VMAIL_DURABILITY_UNSPECIFIED,
            auth_mac: [0; 32],
        }
    }
}

/// Extended delivery counters for CURSUS monitoring (32 bytes, fits IpcMsg.data).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailDeliveryStats {
    pub queued: u32,
    pub transmitting: u32,
    pub remote_accepted: u32,
    pub remote_persisted: u32,
    pub retry_wait: u32,
    pub failed: u32,
    pub expired: u32,
    pub cancelled: u32,
}

impl VmailDeliveryStats {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            queued: 0,
            transmitting: 0,
            remote_accepted: 0,
            remote_persisted: 0,
            retry_wait: 0,
            failed: 0,
            expired: 0,
            cancelled: 0,
        }
    }
}

/// Inline 28-byte status returned by `"veltrix.vmail.net"` (`VMAIL_NET_OP_STATUS`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailNetDaemonStatus {
    pub tls_ready: u32,
    pub listen_port: u32,
    pub tx_ok: u32,
    pub rx_ok: u32,
    pub tls_rejects: u32,
    pub heap_live: u32,
    pub heap_peak: u32,
}

impl VmailNetDaemonStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            tls_ready: 0,
            listen_port: 0,
            tx_ok: 0,
            rx_ok: 0,
            tls_rejects: 0,
            heap_live: 0,
            heap_peak: 0,
        }
    }
}

// ---- Phase 6.1 System-Level Federation Service ("veltrix.federation") ----
pub const FED_SVC_NAME: &str = "veltrix.federation";

pub const FED_OP_STATUS: u64 = 1;           // [] -> FedStatus (40B)
pub const FED_OP_CONFIG: u64 = 2;           // SHM(R: text) -> E_OK (ADMIN)
pub const FED_OP_IDENTITY_BIND: u64 = 3;    // SHM(RW: display_name -> JSON/text summary) (ADMIN)
pub const FED_OP_CONTACT_UPSERT: u64 = 4;   // SHM(R: "alias|id|domain|pk_b64") -> E_OK (DIR|ADMIN)
pub const FED_OP_CONTACT_SYNC: u64 = 5;     // SHM(RW: "alias|id|domain") -> pk_b64 (DIR|ADMIN)
pub const FED_OP_SEND_HPKE: u64 = 6;        // SHM(RW: "sec_level|recipient|subject|body" -> status line) (SEND)
pub const FED_OP_POLL_INBOX: u64 = 7;       // SHM(RW: "" -> summary) (RECV)
pub const FED_OP_INBOX_SEARCH: u64 = 8;     // SHM(RW: query -> matching lines with [HPKE E2EE]) (RECV)
pub const FED_OP_FLUSH: u64 = 9;            // SHM(RW: "" -> "sent=... pending=...") (SEND|ADMIN)
pub const FED_OP_GRANT_APP: u64 = 10;       // data[0..4]=pid, data[4..8]=caps, data[8..12]=quota (ADMIN)
pub const FED_OP_REAUTH: u64 = 11;          // SHM(RW) -> re-auth via Ed25519 challenge/verify (ADMIN)
pub const FED_OP_STATS: u64 = 12;           // SHM(RW) -> detailed zero-leak & perf stats text (public/status)
pub const FED_OP_CONTACT_LIST: u64 = 13;    // SHM(RW) -> contact list text (DIR|RECV|SEND|ADMIN)
pub const FED_OP_REVOKE_SELF: u64 = 14;     // SHM(RW) -> revoke bound identity on Federation (ADMIN)
pub const FED_OP_CLAIM_ADMIN: u64 = 15;     // one-time admin bootstrap claim (first caller or v_shell)
// ---- Phase 7 V-Mail Global Mail ops over Federation TLS 1.3 ----
pub const FED_OP_MAIL_BIND: u64 = 16;       // SHM(RW: "email|pw_or_dash" -> "MAIL_BOUND|...") (ADMIN)
pub const FED_OP_MAIL_ROUTE: u64 = 17;      // SHM(RW: "to[|policy[|sec]]" -> "ROUTE|...") (RECV)
pub const FED_OP_MAIL_SEND: u64 = 18;       // SHM(RW: "mode|to|subj|body" -> "SENT|...") (SEND)
pub const FED_OP_MAIL_INBOX: u64 = 19;      // SHM(RW: "[mailbox|q:...]" -> unified inbox lines) (RECV)
pub const FED_OP_MAIL_READ: u64 = 20;       // SHM(RW: "msg_id" -> full decrypted/verified email) (RECV)
// ---- Horizon 0.3.0 Federation Native Deepening ops ----
pub const FED_OP_DISCOVER: u64 = 21;        // SHM(RW: "ip:port[|udp_port]" -> signed node card) (DIR|ADMIN)
pub const FED_OP_TRUST_NODE: u64 = 22;      // SHM(RW: "node_id|domain|ip:port|ed_b64|hpke_b64|sig_b64") (ADMIN)
pub const FED_OP_FORWARD_SEALED: u64 = 23;  // SHM(RW: "domain_scope|target_node|kind|ciphertext") (SEND)
pub const FED_OP_REMOTE_CALL: u64 = 24;     // SHM(RW: "target_node|svc|payload") (SEND|RECV)
pub const FED_OP_NODE_LIST: u64 = 25;       // SHM(RW: "") -> trusted & discovered nodes list (DIR|RECV|SEND|ADMIN)

/// RSFA domain ops. 40..47 stay reserved for the CIVITAS AURUM private-federation ABI.
pub const FED_OP_DOMAIN_CREATE: u64 = 48;   // SHM: name|vis|life|budget|parent_or_dash|secret
pub const FED_OP_DOMAIN_DISCOVER: u64 = 49; // SHM: domain_id, or empty for the public list
pub const FED_OP_DOMAIN_READ: u64 = 50;     // SHM: domain_id -> member-only secret
pub const FED_OP_DOMAIN_SPEND: u64 = 51;    // SHM: domain_id|amount
pub const FED_OP_DOMAIN_DISSOLVE: u64 = 52; // SHM: domain_id
pub const FED_OP_DOMAIN_MEMBER: u64 = 53;   // SHM: domain_id|principal (owner only)
pub const FED_OP_DOMAIN_CHILDREN: u64 = 54; // SHM: parent_id -> child ids, no secrets
pub const FED_OP_DOMAIN_RESTRICT: u64 = 55;  // SHM: domain_id|new_secret (owner rotates and hides)
pub const FED_OP_DOMAIN_TREATY: u64 = 56;    // SHM: local_root|peer_node|peer_root (lateral, no parent)

/// Per-application Federation capability bitmask (default-deny).
pub const FED_CAP_STATUS: u32 = 1 << 0;
pub const FED_CAP_SEND: u32 = 1 << 1;
pub const FED_CAP_RECV: u32 = 1 << 2;
pub const FED_CAP_DIR: u32 = 1 << 3;
pub const FED_CAP_ADMIN: u32 = 1 << 4;
/// Explicit domain-create capability. Authentication and `FED_CAP_ALL` do not include it.
pub const FED_CAP_DOMAIN_CREATE: u32 = 1 << 5;
pub const FED_CAP_ALL: u32 =
    FED_CAP_STATUS | FED_CAP_SEND | FED_CAP_RECV | FED_CAP_DIR | FED_CAP_ADMIN;

/// Explicit message security levels (never mislabel or claim unavailable modes).
pub const FED_SEC_LOCAL: u8 = 1;      // LOCAL (local sealed mailbox)
pub const FED_SEC_TLS: u8 = 2;        // TLS (TLS 1.3 transport only)
pub const FED_SEC_HPKE_E2EE: u8 = 3;  // HPKE E2EE (RFC 9180 X25519/HKDF-SHA256/ChaCha20Poly1305)
pub const FED_SEC_MLS_E2EE: u8 = 4;   // MLS E2EE (UNAVAILABLE / E_NOSYS on VOS EL0)
pub const FED_SEC_STD_CLEAR: u8 = 5;  // STANDARD CLEAR (unencrypted SMTP/IMAP)
pub const FED_SEC_STD_TLS: u8 = 6;    // STANDARD TLS (STARTTLS/TLS + SPF/DKIM/DMARC)

pub const FED_SHM_MAX: usize = 16384;

/// Inline 40-byte status returned by `FED_OP_STATUS` (fits in 48B `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FedStatus {
    pub online: u32,
    pub bound: u32,
    pub auth_ok: u32,
    pub mls_available: u32, // Always 0 on VOS EL0 (honest E_NOSYS boundary)
    pub contacts: u32,
    pub outbox_pending: u32,
    pub outbox_sent: u32,
    pub inbox_count: u32,
    pub auth_denies: u32,
    pub restarts: u32,
}

impl FedStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            online: 0,
            bound: 0,
            auth_ok: 0,
            mls_available: 0,
            contacts: 0,
            outbox_pending: 0,
            outbox_sent: 0,
            inbox_count: 0,
            auth_denies: 0,
            restarts: 0,
        }
    }
}

/// True when a VFS path targets the private `/data/fed` namespace (owned exclusively by `"veltrix.federation"`).
pub fn vfs_path_is_fed_private(path: &[u8]) -> bool {
    let p = if path.len() > 1 && path[path.len() - 1] == b'/' {
        &path[..path.len() - 1]
    } else {
        path
    };
    p == b"/data/fed" || (p.len() > 10 && &p[..10] == b"/data/fed/")
}

// ---- Genesis Day 0.2.0: Display, Input, Power, TTY & Native Window Manager ABI ----
pub const FB_FMT_NONE: u32 = 0;
pub const FB_FMT_RGBX8888: u32 = 1;
pub const FB_FMT_BGRX8888: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FbInfo {
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format: u32,
    pub size_bytes: u64,
    pub mapped_va: u64,
}

impl FbInfo {
    pub const fn empty() -> Self {
        Self {
            width: 0,
            height: 0,
            stride_pixels: 0,
            pixel_format: FB_FMT_NONE,
            size_bytes: 0,
            mapped_va: 0,
        }
    }
}

pub const INPUT_DEV_UNKNOWN: u16 = 0;
pub const INPUT_DEV_KEYBOARD: u16 = 1;
pub const INPUT_DEV_TABLET: u16 = 2;
pub const INPUT_DEV_MOUSE: u16 = 3;

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_WHEEL: u16 = 0x08;
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub dev_kind: u16,
    pub ev_type: u16,
    pub code: u16,
    pub _pad: u16,
    pub value: i32,
    pub timestamp_ms: u64,
}

impl InputEvent {
    pub const fn empty() -> Self {
        Self {
            dev_kind: INPUT_DEV_UNKNOWN,
            ev_type: 0,
            code: 0,
            _pad: 0,
            value: 0,
            timestamp_ms: 0,
        }
    }
}

pub const POWER_OP_SHUTDOWN: u64 = 1;
pub const POWER_OP_REBOOT: u64 = 2;

pub const TTY_OP_ATTACH: u64 = 1;
pub const TTY_OP_READ_OUT: u64 = 2;
pub const TTY_OP_WRITE_IN: u64 = 3;
pub const TTY_OP_DETACH: u64 = 4;

/// Native EL0 Window Manager / Compositor IPC service (`"veltrix.wm"`).
pub const WM_SVC_NAME: &str = "veltrix.wm";
pub const WM_OP_CREATE_WIN: u64 = 1; // data=[w:u32,h:u32,flags:u32,tlen:u32,title[..32]], cap=SHM(R) -> [win_id:u32, fmt:u32]
pub const WM_OP_PRESENT: u64 = 2;    // data=[win_id:u32,x:u32,y:u32,w:u32,h:u32] -> E_OK
pub const WM_OP_POLL_EVENT: u64 = 3; // data=[win_id:u32] -> [kind:u32, a:i32, b:i32, c:u32, d:u32]
pub const WM_OP_CLOSE_WIN: u64 = 4;  // data=[win_id:u32] -> E_OK
pub const WM_OP_LAUNCH_APP: u64 = 5; // data=[path...] -> E_OK
// Horizon 0.3.0 Window Manager extensions
pub const WM_OP_SET_WIN_SHM: u64 = 6;   // data=[win_id:u32,w:u32,h:u32], cap=SHM(R) -> E_OK
pub const WM_OP_HEARTBEAT: u64 = 7;     // data=[win_id:u32] -> E_OK (ANR keepalive)
pub const WM_OP_NOTIFY: u64 = 8;        // data=[level:u32,tlen:u32,blen:u32,title+body[..36]] -> E_OK
pub const WM_OP_CLIPBOARD_SET: u64 = 9; // data=[len:u32,inline...], optional cap=SHM(R) -> E_OK
pub const WM_OP_CLIPBOARD_GET: u64 = 10;// data=[max_len:u32], optional cap=SHM(RW) -> [len:u32,inline...]
pub const WM_OP_GET_THEME: u64 = 11;    // -> [dark_mode:u32, fb_w:u32, fb_h:u32]
pub const WM_OP_SET_THEME: u64 = 12;    // data=[dark_mode:u32] -> E_OK
pub const WM_OP_GET_FONT_SHM: u64 = 13; // -> rep.cap=RO SHM, data=[size_bytes:u32]
pub const WM_OP_SCREEN_CAPTURE: u64 = 14;// data=[req_w:u32,req_h:u32], cap=SHM(RW) -> [out_w:u32,out_h:u32,bytes:u32]
pub const WM_OP_WIN_ACTION: u64 = 15;   // data=[win_id:u32,action:u32] (1=min,2=max,3=focus,4=close)

pub const WM_WIN_ACT_MINIMIZE: u32 = 1;
pub const WM_WIN_ACT_MAXIMIZE: u32 = 2;
pub const WM_WIN_ACT_FOCUS: u32 = 3;
pub const WM_WIN_ACT_CLOSE: u32 = 4;

pub const WM_EVT_NONE: u32 = 0;
pub const WM_EVT_KEY: u32 = 1;           // a=ascii_or_keycode, b=pressed(1)/released(0), c=evdev_code, d=mods
pub const WM_EVT_MOUSE_DOWN: u32 = 2;    // a=local_x, b=local_y, c=button
pub const WM_EVT_MOUSE_UP: u32 = 3;      // a=local_x, b=local_y, c=button
pub const WM_EVT_MOUSE_MOVE: u32 = 4;    // a=local_x, b=local_y
pub const WM_EVT_CLOSE_REQ: u32 = 5;     // user clicked window close button
pub const WM_EVT_RESIZE: u32 = 6;        // a=new_client_w, b=new_client_h
pub const WM_EVT_THEME_CHANGED: u32 = 7; // a=dark_mode(1/0)
pub const WM_EVT_FOCUS: u32 = 8;         // a=focused(1/0)
pub const WM_EVT_MOUSE_WHEEL: u32 = 9;   // a=delta_y (+1 up / -1 down), b=local_y, c=local_x

pub const WM_KEY_MOD_SHIFT: u32 = 1 << 0;
pub const WM_KEY_MOD_CTRL: u32 = 1 << 1;
pub const WM_KEY_MOD_ALT: u32 = 1 << 2;
pub const WM_KEY_MOD_SUPER: u32 = 1 << 3;

pub const WM_KEY_UP: i32 = 0x100;
pub const WM_KEY_DOWN: i32 = 0x101;
pub const WM_KEY_LEFT: i32 = 0x102;
pub const WM_KEY_RIGHT: i32 = 0x103;
pub const WM_KEY_HOME: i32 = 0x104;
pub const WM_KEY_END: i32 = 0x105;
pub const WM_KEY_PGUP: i32 = 0x106;
pub const WM_KEY_PGDN: i32 = 0x107;
pub const WM_KEY_DELETE: i32 = 0x108;

/// Horizon 0.3.0 Package Manager service (`"veltrix.pkg"`, format VPK1).
pub const PKG_SVC_NAME: &str = "veltrix.pkg";
pub const VPK_MAGIC: [u8; 4] = *b"VPK1";
pub const VPK_OP_LIST: u64 = 1;
pub const VPK_OP_INSTALL_SHM: u64 = 2;
pub const VPK_OP_UNINSTALL: u64 = 3;
pub const VPK_OP_ROLLBACK: u64 = 4;
pub const VPK_OP_LAUNCH: u64 = 5;
pub const VPK_OP_INFO: u64 = 6;
pub const VPK_OP_VERIFY: u64 = 7;

/// Horizon 0.3.0 Native Media SDK & VirtIO-Sound kernel metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AudioInfo {
    pub present: u32,
    pub device_id: u32,
    pub sample_rate: u32,
    pub channels: u16,
    pub bits: u16,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active: u32,
    pub _pad: u32,
}

impl AudioInfo {
    pub const fn empty() -> Self {
        Self {
            present: 0,
            device_id: 0,
            sample_rate: 48_000,
            channels: 2,
            bits: 16,
            tx_bytes: 0,
            rx_bytes: 0,
            active: 0,
            _pad: 0,
        }
    }
}

pub const AUDIO_CTL_PREPARE: u64 = 1;
pub const AUDIO_CTL_START_TX: u64 = 2;
pub const AUDIO_CTL_STOP_TX: u64 = 3;
pub const AUDIO_CTL_START_RX: u64 = 4;
pub const AUDIO_CTL_STOP_RX: u64 = 5;

pub const MEDIA_SVC_NAME: &str = "veltrix.media";
pub const MEDIA_OP_CAPS: u64 = 1;
pub const MEDIA_OP_AUDIO_PERM: u64 = 2;
pub const MEDIA_OP_PLAY_TONE: u64 = 3;
pub const MEDIA_OP_PLAY_PCM_SHM: u64 = 4;
pub const MEDIA_OP_CAP_START: u64 = 5;
pub const MEDIA_OP_CAP_STOP: u64 = 6;
pub const MEDIA_OP_CAPTURE_SCREEN: u64 = 7;
pub const MEDIA_OP_FRAME_SUBMIT: u64 = 8;
pub const MEDIA_OP_FRAME_POLL: u64 = 9;
pub const MEDIA_OP_MIC_TEST: u64 = 10;
pub const MEDIA_OP_AUDIO_STATUS: u64 = 11;
pub const MEDIA_OP_NET_FRAME_SEND: u64 = 12;
pub const MEDIA_OP_NET_FRAME_RECV: u64 = 13;

/// Horizon 0.3.0 AURUM IV Native EL0 service (`"veltrix.aurum"`).
pub const AURUM_SVC_NAME: &str = "veltrix.aurum";
pub const AURUM_SHM_MAX: usize = 32768;
pub const AURUM_OP_STATUS: u64 = 1;
pub const AURUM_OP_VERIFY_BINDING: u64 = 2;
pub const AURUM_OP_EXPORT_DATA: u64 = 3;
pub const AURUM_OP_BOOK_STATUS: u64 = 4;
pub const AURUM_OP_CHAT_SEND: u64 = 5;
pub const AURUM_OP_CHAT_LIST: u64 = 6;
pub const AURUM_OP_LETTER_SEND: u64 = 7;
pub const AURUM_OP_LETTER_LIST: u64 = 8;
pub const AURUM_OP_MEMORY_ADD: u64 = 9;
pub const AURUM_OP_MEMORY_LIST: u64 = 10;
pub const AURUM_OP_OLM_PREKEY: u64 = 11;
pub const AURUM_OP_OLM_RECV: u64 = 12;
pub const AURUM_OP_BOOK_COMPILE: u64 = 13;
pub const AURUM_OP_CLAIM_OWNER: u64 = 14;
pub const AURUM_OP_AUTHORIZE_PID: u64 = 15;
pub const AURUM_OP_INIT_ID: u64 = 16;
pub const AURUM_OP_BIND: u64 = 17;
pub const AURUM_OP_UNBIND: u64 = 18;
pub const AURUM_OP_DOMAIN_ALIAS: u64 = 19;
pub const AURUM_OP_SEAL_MSG: u64 = 20;
pub const AURUM_OP_OPEN_MSG: u64 = 21;
pub const AURUM_OP_NET_SEND: u64 = 22;
pub const AURUM_OP_NET_RECV: u64 = 23;
pub const AURUM_OP_FED_SEND: u64 = 24;
pub const AURUM_OP_FED_POLL: u64 = 25;
pub const AURUM_OP_DIAGNOSTICS: u64 = 26;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AurumStatus {
    pub initialized: u32,
    pub bound: u32,
    pub msg_count: u32,
    pub letter_count: u32,
    pub memory_count: u32,
    pub auth_denies: u32,
    pub vault_persisted: u32,
    pub olm_ratchet_tx: u32,
    pub olm_ratchet_rx: u32,
    pub olm_otk_count: u32,
    pub retired_domains: u32,
    pub production_clearance: u32,
}

impl AurumStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            initialized: 0,
            bound: 0,
            msg_count: 0,
            letter_count: 0,
            memory_count: 0,
            auth_denies: 0,
            vault_persisted: 0,
            olm_ratchet_tx: 0,
            olm_ratchet_rx: 0,
            olm_otk_count: 0,
            retired_domains: 0,
            production_clearance: 0,
        }
    }
}

// ---- VTX Genesis 0.0.1 native EL0 service protocol (userspace service "veltrix.vtx") ----
// Strictly isolated test quota exchange & double-entry integer ledger (live_market_enabled = 0).

pub const VTX_SERVICE_NAME: &str = "veltrix.vtx";
pub const VTX_VERSION_STR: &str = "0.0.1";
pub const VTX_ENV_ISOLATED_TEST: &str = "VTX-TEST-ISOLATED";

pub const VTX_OP_STATUS: u64 = 1;
pub const VTX_OP_AUTH: u64 = 2;
pub const VTX_OP_LOGOUT: u64 = 3;
pub const VTX_OP_WHOAMI: u64 = 4;
pub const VTX_OP_CREATE_ACCOUNT: u64 = 5;
pub const VTX_OP_REGISTER_ASSET: u64 = 6;
pub const VTX_OP_MINT: u64 = 7;
pub const VTX_OP_BALANCE: u64 = 8;
pub const VTX_OP_TRANSFER: u64 = 9;
pub const VTX_OP_FREEZE: u64 = 10;
pub const VTX_OP_UNFREEZE: u64 = 11;
pub const VTX_OP_CONSUME: u64 = 12;
pub const VTX_OP_BURN: u64 = 13;
pub const VTX_OP_VERIFY: u64 = 14;
pub const VTX_OP_AUDIT_GET: u64 = 15;
pub const VTX_OP_ASSET_INFO: u64 = 16;
pub const VTX_OP_METER_SYNC: u64 = 17;
pub const VTX_OP_BUDGET_SET: u64 = 18;
pub const VTX_OP_RESOURCE_LOG: u64 = 19;
/// Bot market operations. These numbers stay clear of meter, budget, and resource ops 17..=19.
pub const VTX_OP_BOT_REGISTER: u64 = 20;
pub const VTX_OP_BOT_QUERY: u64 = 21;
pub const VTX_OP_BOT_HIRE: u64 = 22;
pub const VTX_OP_CONTRACT_TRANSITION: u64 = 23;
pub const VTX_OP_BUDGET_ALLOC: u64 = 24;
pub const VTX_OP_BUDGET_METER: u64 = 25;
pub const VTX_OP_PASSPORT_ISSUE: u64 = 26;
pub const VTX_OP_PASSPORT_VERIFY: u64 = 27;
pub const VTX_OP_PASSPORT_REVOKE: u64 = 28;
pub const VTX_OP_MARKET_SUMMARY: u64 = 29;
pub const VTX_OP_CONTRACT_SETTLE: u64 = 30;
pub const VTX_OP_PLUGIN_BIND: u64 = 31;
/// Request flag. A set bit refuses the call while `live_market` stays 0.
pub const MERCATUS_FLAG_LIVE: u32 = 1 << 0;
/// Bot claims an independent session. Prompt-only templates are still rejected.
pub const MERCATUS_FLAG_INDEPENDENT: u32 = 1 << 1;
pub const MERCATUS_FLAG_LONG_TERM: u32 = 1 << 2;
/// No arguments. Inline little-endian reply: PID, active cores, SMP flag (3 x u32), scheduler ticks (u64).
pub const VTX_OP_CALLER_CPU: u64 = 40;

/// VTX error codes (negative i64, distinct from generic kernel errnos via -100..-127).
pub const VTX_ERR_UNAUTH: i64 = -101;
pub const VTX_ERR_FORBIDDEN_ASSET: i64 = -102;
pub const VTX_ERR_INSUFFICIENT: i64 = -103;
pub const VTX_ERR_IDEM_CONFLICT: i64 = -104;
pub const VTX_ERR_OVERFLOW: i64 = -105;
pub const VTX_ERR_SUPPLY_CAP: i64 = -106;
pub const VTX_ERR_CONSERVATION: i64 = -107;
pub const VTX_ERR_AUDIT_BROKEN: i64 = -108;
pub const VTX_ERR_NOT_FOUND: i64 = -109;
pub const VTX_ERR_EXISTS: i64 = -110;
pub const VTX_ERR_INVALID: i64 = -111;
pub const VTX_ERR_CAPACITY: i64 = -112;
pub const VTX_ERR_SUSPENDED: i64 = -113;
pub const VTX_ERR_STORAGE: i64 = -114;
pub const VTX_ERR_RATE_LIMITED: i64 = -115;
pub const VTX_ERR_SESSION_STALE: i64 = -116;
pub const VTX_ERR_ARCHIVE: i64 = -117;
pub const VTX_ERR_MARKET_DISABLED: i64 = -118;
pub const VTX_ERR_BUDGET_EXHAUSTED: i64 = -119;
pub const VTX_ERR_PASSPORT_INVALID: i64 = -120;
pub const VTX_ERR_PASSPORT_REVOKED: i64 = -121;
pub const VTX_ERR_PROMPT_ONLY_BOT: i64 = -122;
pub const VTX_ERR_PRIV_ESCALATION: i64 = -123;

pub const VTX_FUNDING_SELF: u8 = 1;
pub const VTX_FUNDING_USER: u8 = 2;
pub const VTX_FUNDING_BUDGETED: u8 = 3;
pub const VTX_FUNDING_HYBRID: u8 = 4;

pub const VTX_HIRE_SINGLE_MEETING: u8 = 1;
pub const VTX_HIRE_SINGLE_TASK: u8 = 2;
pub const VTX_HIRE_TIMED: u8 = 3;
pub const VTX_HIRE_SUBSCRIPTION: u8 = 4;
pub const VTX_HIRE_LONG_LICENSE: u8 = 5;
pub const VTX_HIRE_PRIVATE_BOT: u8 = 6;
pub const VTX_HIRE_ORG_DEDICATED: u8 = 7;
pub const VTX_HIRE_APP_PLUGIN: u8 = 8;

pub const VTX_AGENT_STATE_REGISTERED: u8 = 1;
pub const VTX_AGENT_STATE_HIRED: u8 = 2;
pub const VTX_AGENT_STATE_AUTHORIZED: u8 = 3;
pub const VTX_AGENT_STATE_ACTIVE: u8 = 4;
pub const VTX_AGENT_STATE_SUSPENDED: u8 = 5;
pub const VTX_AGENT_STATE_COMPLETED: u8 = 6;
pub const VTX_AGENT_STATE_TERMINATED: u8 = 7;

pub const VTX_ROLE_ISSUER_ADMIN: u8 = 1;
pub const VTX_ROLE_STANDARD: u8 = 2;
pub const VTX_ROLE_AUDITOR: u8 = 3;
pub const VTX_ROLE_SUSPENDED: u8 = 4;

pub const VTX_ASSET_FLAG_ISOLATED_TEST: u32 = 1 << 0;
pub const VTX_ASSET_FLAG_REAL_FUNDS: u32 = 1 << 1;
pub const VTX_ASSET_FLAG_THIRD_PARTY_SUB: u32 = 1 << 2;

pub const VTX_MAX_CODE_LEN: usize = 24;
pub const VTX_MAX_SYMBOL_LEN: usize = 16;
pub const VTX_MAX_UNIT_LEN: usize = 16;
pub const VTX_MAX_TOKEN_LEN: usize = 48;
pub const VTX_MAX_IDEM_LEN: usize = 32;

/// True when `path` targets the VTX private ledger storage namespace (`/data/vtx` or `/data/vtx/...`).
pub fn vfs_path_is_vtx_private(path: &[u8]) -> bool {
    path == b"/data/vtx"
        || path == b"/data/vtx/"
        || (path.len() >= 10 && &path[0..10] == b"/data/vtx/")
}

/// True when `path` targets the AURUM IV private storage namespace (`/data/aurum` or `/data/aurum/...`).
pub fn vfs_path_is_aurum_private(path: &[u8]) -> bool {
    path == b"/data/aurum"
        || path == b"/data/aurum/"
        || (path.len() >= 12 && &path[0..12] == b"/data/aurum/")
}

/// Live status summary returned inline by `VTX_OP_STATUS` (48 bytes, fits in `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VtxServiceStatus {
    pub account_count: u32,
    pub asset_count: u32,
    pub wallet_count: u32,
    pub tx_count: u32,
    pub audit_seq: u64,
    pub snapshot_gen: u64,
    pub owner_pid: u32,
    pub storage_ok: u32,
    pub isolated_test_only: u32,
    pub live_market_enabled: u32,
}

impl VtxServiceStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            account_count: 0,
            asset_count: 0,
            wallet_count: 0,
            tx_count: 0,
            audit_seq: 0,
            snapshot_gen: 0,
            owner_pid: 0,
            storage_ok: 0,
            isolated_test_only: 1,
            live_market_enabled: 0,
        }
    }
}

/// Unified fixed-size V-SHM request envelope for `"veltrix.vtx"` IPC operations (256 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VtxIpcReq {
    pub op: u32,
    pub flags: u32,
    pub role: u8,
    pub _pad0: [u8; 3],
    pub code_len: u32,
    pub code: [u8; VTX_MAX_CODE_LEN],
    pub target_len: u32,
    pub target: [u8; VTX_MAX_CODE_LEN],
    pub symbol_len: u32,
    pub symbol: [u8; VTX_MAX_SYMBOL_LEN],
    pub unit_len: u32,
    pub unit: [u8; VTX_MAX_UNIT_LEN],
    pub token_len: u32,
    pub token: [u8; VTX_MAX_TOKEN_LEN],
    pub idem_len: u32,
    pub idem: [u8; VTX_MAX_IDEM_LEN],
    pub amount: u64,
    pub aux_u64: u64,
}

impl VtxIpcReq {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            op: 0,
            flags: 0,
            role: 0,
            _pad0: [0; 3],
            code_len: 0,
            code: [0; VTX_MAX_CODE_LEN],
            target_len: 0,
            target: [0; VTX_MAX_CODE_LEN],
            symbol_len: 0,
            symbol: [0; VTX_MAX_SYMBOL_LEN],
            unit_len: 0,
            unit: [0; VTX_MAX_UNIT_LEN],
            token_len: 0,
            token: [0; VTX_MAX_TOKEN_LEN],
            idem_len: 0,
            idem: [0; VTX_MAX_IDEM_LEN],
            amount: 0,
            aux_u64: 0,
        }
    }
}

/// Unified fixed-size V-SHM response envelope from `"veltrix.vtx"` (192 bytes).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VtxIpcResp {
    pub status: i64,
    pub tx_id: u64,
    pub audit_seq: u64,
    pub account_id: u64,
    pub asset_id: u32,
    pub replayed: u32,
    pub available: u64,
    pub frozen: u64,
    pub total: u64,
    pub minted: u64,
    pub burned: u64,
    pub consumed: u64,
    pub circulating: u64,
    pub max_supply: u64,
    pub op_code: u32,
    pub outcome: u32,
    pub actor_id: u64,
    pub from_id: u64,
    pub to_id: u64,
    pub amount: u64,
    pub timestamp_ms: u64,
    pub hash_prefix: [u8; 16],
    pub code_len: u32,
    pub role: u8,
    pub _pad: [u8; 3],
    pub code: [u8; VTX_MAX_CODE_LEN],
}

impl VtxIpcResp {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            status: 0,
            tx_id: 0,
            audit_seq: 0,
            account_id: 0,
            asset_id: 0,
            replayed: 0,
            available: 0,
            frozen: 0,
            total: 0,
            minted: 0,
            burned: 0,
            consumed: 0,
            circulating: 0,
            max_supply: 0,
            op_code: 0,
            outcome: 0,
            actor_id: 0,
            from_id: 0,
            to_id: 0,
            amount: 0,
            timestamp_ms: 0,
            hash_prefix: [0; 16],
            code_len: 0,
            role: 0,
            _pad: [0; 3],
            code: [0; VTX_MAX_CODE_LEN],
        }
    }
}

/// Fixed request for opcodes 20..=31. It is not `VtxIpcReq`.
/// Opcode 23 reads the next lifecycle state from `hire_mode`.
/// Opcode 30 reads the final state from `hire_mode`.
/// The reply is a `VtxIpcResp` at shared-memory offset 512.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MercatusIpcReq {
    pub op: u32,
    pub flags: u32,
    pub exec_env: u8,
    pub hire_mode: u8,
    pub funding_mode: u8,
    pub license: u8,
    pub agent_len: u8,
    pub vendor_len: u8,
    pub version_len: u8,
    pub model_len: u8,
    pub tool_len: u8,
    pub plugin_len: u8,
    pub meeting_len: u8,
    pub idem_len: u8,
    pub _pad: [u8; 4],
    pub agent: [u8; 24],
    pub vendor: [u8; 24],
    pub version: [u8; 16],
    pub model: [u8; 24],
    pub tool: [u8; 16],
    pub plugin: [u8; 16],
    pub meeting: [u8; 16],
    pub idem: [u8; 32],
    pub signature: [u8; 32],
    pub vendor_account: u64,
    pub capability_bits: u64,
    pub amount: u64,
    pub aux: u64,
    pub per_task_cap: u64,
    pub ttl_ms: u64,
    pub base_hire: u64,
    pub req_cpu_ms: u64,
    pub asset_id: u32,
    pub max_concurrency: u32,
    pub data_scope: u32,
    pub req_mem_mb: u32,
    pub permissions: u32,
    pub tool_mask: u32,
}

impl MercatusIpcReq {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            op: 0,
            flags: 0,
            exec_env: 0,
            hire_mode: 0,
            funding_mode: 0,
            license: 0,
            agent_len: 0,
            vendor_len: 0,
            version_len: 0,
            model_len: 0,
            tool_len: 0,
            plugin_len: 0,
            meeting_len: 0,
            idem_len: 0,
            _pad: [0; 4],
            agent: [0; 24],
            vendor: [0; 24],
            version: [0; 16],
            model: [0; 24],
            tool: [0; 16],
            plugin: [0; 16],
            meeting: [0; 16],
            idem: [0; 32],
            signature: [0; 32],
            vendor_account: 0,
            capability_bits: 0,
            amount: 0,
            aux: 0,
            per_task_cap: 0,
            ttl_ms: 0,
            base_hire: 0,
            req_cpu_ms: 0,
            asset_id: 0,
            max_concurrency: 0,
            data_scope: 0,
            req_mem_mb: 0,
            permissions: 0,
            tool_mask: 0,
        }
    }
}

const _: () = assert!(MercatusIpcReq::SIZE <= 512);




