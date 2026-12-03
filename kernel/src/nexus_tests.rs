//! Nexus 0.0.4 comprehensive on-target verification suite:
//! - Native kernel IPC (SEND/RECV/CALL/REPLY + capability transfer)
//! - Capability-based access control (least privilege, strict attenuation, E_PERM enforcement)
//! - Real EL0 userspace system services ("veltrix.kv", "veltrix.echo", "veltrix.faulty")
//! - Service registration & discovery
//! - Process & service fault isolation (NULL crash & kernel-write crash mid-request -> E_PIPE,
//!   kernel and sibling services stay healthy, service recovery succeeds, zero PMM page leaks)

use core::sync::atomic::Ordering;
use veltrix_abi::{RIGHT_SVC_LOOKUP, RIGHT_SVC_REGISTER};
use veltrix_exception::{irq_restore, irq_save};
use veltrix_nexus::{
    self as nexus, CAP_DENIES, FAULT_CLEANUPS, IPC_CALLS, IPC_RECVS, IPC_REPLIES, IPC_SENDS,
    SVC_LOOKUPS, SVC_REGISTERS,
};
use veltrix_pmm::PhysAllocator;
use veltrix_sched::{self as sched, SpawnError};
use veltrix_uart;

static ELF_SVC_KV: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/svc_kv");
static ELF_SVC_ECHO: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/svc_echo");
static ELF_SVC_FAULTY: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/svc_faulty");
static ELF_CLIENT: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_nexus_client");
static ELF_UNPRIV: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_nexus_unpriv");
static ELF_RECOVERY: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/u_nexus_recovery");

/// Atomically spawn a user ELF and grant initial ServiceAuthority rights before it can run.
fn spawn_with_svc_rights(name: &str, elf: &[u8], svc_rights: u32) -> Result<u32, SpawnError> {
    let daif = irq_save();
    let res = sched::spawn_user_elf(name, elf, 0, 0).map(|(pid, _tid)| {
        if svc_rights != 0 {
            let _ = nexus::grant_service_authority(pid, svc_rights);
        }
        pid
    });
    irq_restore(daif);
    res
}

pub fn run_nexus_suite() -> bool {
    veltrix_uart::print("[nexus] === Nexus 0.0.4 verification suite ===\r\n");
    let mut pass = 0u32;
    let mut fail = 0u32;

    macro_rules! check {
        ($name:expr, $cond:expr) => {{
            if $cond {
                veltrix_uart::print("[nexus] PASS ");
                veltrix_uart::print($name);
                veltrix_uart::print("\r\n");
                pass += 1;
            } else {
                veltrix_uart::print("[nexus] FAIL ");
                veltrix_uart::print($name);
                veltrix_uart::print("\r\n");
                fail += 1;
            }
        }};
    }

    sched::reap_dead();
    let pages_before = PhysAllocator::free_pages();

    // 1. Spawn real EL0 userspace system services with REGISTER|LOOKUP rights.
    let svc_rights = RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP;
    let kv_pid = spawn_with_svc_rights("svc_kv", ELF_SVC_KV, svc_rights);
    let echo_pid = spawn_with_svc_rights("svc_echo", ELF_SVC_ECHO, svc_rights);
    let faulty_pid = spawn_with_svc_rights("svc_faulty", ELF_SVC_FAULTY, svc_rights);
    let services_started = kv_pid.is_ok() && echo_pid.is_ok() && faulty_pid.is_ok();

    // Give services a few ticks to create endpoints and register names.
    sched::sleep_ms(40);
    check!(
        "userspace_services_registered",
        services_started && SVC_REGISTERS.load(Ordering::Relaxed) >= 3
    );

    // 2. Spawn unprivileged process (NO ServiceAuthority) -> verify capability denials (E_PERM).
    let denies_before = CAP_DENIES.load(Ordering::Relaxed);
    let unpriv_ok = match spawn_with_svc_rights("u_nexus_unpriv", ELF_UNPRIV, 0) {
        Ok(pid) => match sched::wait_process(pid, 4000) {
            Some(ex) => !ex.faulted && ex.exit_code == 0,
            None => false,
        },
        Err(_) => false,
    };
    let denies_delta = CAP_DENIES.load(Ordering::Relaxed) - denies_before;
    check!("capability_access_control", unpriv_ok && denies_delta >= 5);

    // 3. Spawn client (LOOKUP-only right) -> discovers services, calls kv/echo,
    //    verifies cap attenuation & cap transfer, triggers svc_faulty NULL crash -> E_PIPE,
    //    and proves kv + echo still work after crash!
    let faults_before = FAULT_CLEANUPS.load(Ordering::Relaxed);
    let client_ok = match spawn_with_svc_rights("u_nexus_client", ELF_CLIENT, RIGHT_SVC_LOOKUP) {
        Ok(pid) => match sched::wait_process(pid, 5000) {
            Some(ex) => !ex.faulted && ex.exit_code == 0,
            None => false,
        },
        Err(_) => false,
    };
    let faulty_exited_faulted = match faulty_pid {
        Ok(fpid) => match sched::wait_process(fpid, 2000) {
            Some(ex) => ex.faulted,
            None => false,
        },
        Err(_) => false,
    };
    check!(
        "ipc_discovery_and_fault_isolation",
        client_ok
            && faulty_exited_faulted
            && FAULT_CLEANUPS.load(Ordering::Relaxed) > faults_before
            && IPC_CALLS.load(Ordering::Relaxed) >= 7
            && IPC_REPLIES.load(Ordering::Relaxed) >= 6
            && IPC_SENDS.load(Ordering::Relaxed) >= 1
            && IPC_RECVS.load(Ordering::Relaxed) >= 8
            && SVC_LOOKUPS.load(Ordering::Relaxed) >= 3
    );

    // 4. Service restart & recovery + second crash mode (illegal kernel write inside service!)
    let faulty2_pid = spawn_with_svc_rights("svc_faulty_2", ELF_SVC_FAULTY, svc_rights);
    sched::sleep_ms(30);
    let rec_ok = match spawn_with_svc_rights("u_nexus_recovery", ELF_RECOVERY, RIGHT_SVC_LOOKUP) {
        Ok(pid) => match sched::wait_process(pid, 5000) {
            Some(ex) => !ex.faulted && ex.exit_code == 0,
            None => false,
        },
        Err(_) => false,
    };
    let faulty2_faulted = match faulty2_pid {
        Ok(fpid) => match sched::wait_process(fpid, 2000) {
            Some(ex) => ex.faulted,
            None => false,
        },
        Err(_) => false,
    };
    check!("service_recovery_and_kernel_write_isolation", rec_ok && faulty2_faulted);

    // 5. Clean teardown of persistent userspace services + zero PMM page leak check!
    if let Ok(pid) = kv_pid {
        let _ = sched::kill_process(pid);
    }
    if let Ok(pid) = echo_pid {
        let _ = sched::kill_process(pid);
    }
    sched::reap_dead();
    let pages_after = PhysAllocator::free_pages();
    let leaked = pages_before.saturating_sub(pages_after);

    veltrix_uart::print("[nexus] stats calls=");
    print_u64(IPC_CALLS.load(Ordering::Relaxed));
    veltrix_uart::print(" replies=");
    print_u64(IPC_REPLIES.load(Ordering::Relaxed));
    veltrix_uart::print(" cap_denies=");
    print_u64(CAP_DENIES.load(Ordering::Relaxed));
    veltrix_uart::print(" svc_reg=");
    print_u64(SVC_REGISTERS.load(Ordering::Relaxed));
    veltrix_uart::print(" svc_lkp=");
    print_u64(SVC_LOOKUPS.load(Ordering::Relaxed));
    veltrix_uart::print(" fault_cleanups=");
    print_u64(FAULT_CLEANUPS.load(Ordering::Relaxed));
    veltrix_uart::print(" leaked=");
    print_u64(leaked as u64);
    veltrix_uart::print("\r\n");

    check!("nexus_teardown_zero_leak", leaked == 0);

    veltrix_uart::print("[nexus] summary pass=");
    print_u64(pass as u64);
    veltrix_uart::print(" fail=");
    print_u64(fail as u64);
    veltrix_uart::print(" total=");
    print_u64((pass + fail) as u64);
    veltrix_uart::print("\r\n");

    if fail == 0 {
        veltrix_uart::print("[nexus] NEXUS_ALL_PASS\r\n");
        true
    } else {
        veltrix_uart::print("[nexus] NEXUS_FAIL\r\n");
        false
    }
}

fn print_u64(v: u64) {
    if v == 0 {
        veltrix_uart::print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut n = v;
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        veltrix_uart::print(s);
    }
}
