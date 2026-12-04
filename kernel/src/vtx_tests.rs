//! VTX Genesis 0.0.1 — Real On-Target QEMU ARM64 Acceptance Suite (`--features vtx_accept`).
//! Orchestrates:
//!   1. Isolated EL0 system services (`svc_vfs`, `v_init`, `svc_vtx`, `svc_log`)
//!   2. `u_vtx_test` (Boot 1: Fresh Genesis lifecycle, ACL, security, conservation, audit chain;
//!      Boot 2/3: Cold-reboot & backup-superblock persistence recovery verification)
//!   3. Boot 1: 3 simultaneous concurrent `u_vtx_worker` EL0 processes racing against `svc_vtx`
//!   4. Boot 1: Live interactive `v_shell` CLI driving `vtx` commands over UART RX
//!   5. Boot 1: Live fault-recovery test killing `svc_vtx` -> `v_init` auto-restarts `svc_vtx`
//!      -> reloads dual-slot snapshot -> `u_vtx_test` confirms 0 loss & unbroken audit chain!
//!   6. Clean teardown & zero PMM/SHM leak verification.

use crate::foundation_tests::{spawn_disk_elf, ELF_SVC_VFS, ELF_V_INIT};
use veltrix_abi::*;
use veltrix_nexus::{
    grant_block_device, grant_console_authority, grant_proc_authority, grant_service_authority,
    shm_live_counts,
};
use veltrix_pmm::PhysAllocator;
use veltrix_sched::{kill_process, poll_process_exit, reap_dead, sleep_ms, spawn_user_elf};
use veltrix_uart;

fn wait_proc(pid: u32, timeout_ms: u64) -> bool {
    let deadline = veltrix_timer::uptime_ms() + timeout_ms;
    loop {
        if let Some(ex) = poll_process_exit(pid) {
            return !ex.faulted && ex.exit_code == 0;
        }
        if veltrix_timer::uptime_ms() >= deadline {
            let _ = kill_process(pid);
            return false;
        }
        sleep_ms(10);
    }
}

fn find_live_pid_by_name(target: &[u8]) -> Option<u32> {
    for slot in 1..32usize {
        if let Some(pi) = veltrix_sched::proc_info(slot) {
            if pi.state == 1 && pi.pid != 0 {
                let end = pi.name.iter().position(|&b| b == 0).unwrap_or(pi.name.len());
                if &pi.name[..end] == target {
                    return Some(pi.pid);
                }
            }
        }
    }
    None
}

pub fn run_vtx_suite() -> bool {
    veltrix_uart::print("[vtx] === VTX Genesis 0.0.1 QEMU ARM64 Acceptance Suite ===\r\n");
    reap_dead();
    let pmm_start = PhysAllocator::free_pages();
    let mut all_ok = true;

    // 1. Boot V-FS & V-Init (which dynamically spawns svc_vtx from /bin/svc_vtx)
    let vfs_pid = match spawn_user_elf("svc_vfs", ELF_SVC_VFS, 0, 0) {
        Ok((pid, _)) => {
            let _ = grant_service_authority(pid, RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP);
            let _ = grant_block_device(pid, 0, RIGHT_BLK_READ);
            let _ = grant_block_device(pid, 1, RIGHT_BLK_READ | RIGHT_BLK_WRITE);
            pid
        }
        Err(_) => {
            veltrix_uart::print("[vtx] FAIL spawn svc_vfs\r\n");
            return false;
        }
    };
    sleep_ms(80);

    let init_pid = match spawn_user_elf("v_init", ELF_V_INIT, 0, 0) {
        Ok((pid, _)) => {
            let _ = grant_service_authority(pid, RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP);
            let _ = grant_proc_authority(pid, RIGHT_PROC_SPAWN | RIGHT_PROC_MANAGE);
            let _ = grant_console_authority(pid);
            pid
        }
        Err(_) => {
            let _ = kill_process(vfs_pid);
            veltrix_uart::print("[vtx] FAIL spawn v_init\r\n");
            return false;
        }
    };
    // Wait for v_init to finish booting all managed services (including svc_vtx & svc_crash_demo cap)
    // before kernel-side spawn_disk_elf accesses VirtIO-blk bootdisk.
    let wait_deadline = veltrix_timer::uptime_ms() + 5000;
    while veltrix_timer::uptime_ms() < wait_deadline {
        if find_live_pid_by_name(b"svc_vtx").is_some() {
            break;
        }
        sleep_ms(50);
    }
    sleep_ms(800);
    while veltrix_timer::uptime_ms() < wait_deadline
        && find_live_pid_by_name(b"svc_crash_demo").is_some()
    {
        sleep_ms(50);
    }

    let log_pid = spawn_disk_elf(
        "/bin/svc_log",
        "svc_log",
        RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
        false,
    );
    sleep_ms(60);

    // 2. Run primary acceptance client (`u_vtx_test`)
    let test_ok = if let Some(pid) =
        spawn_disk_elf("/bin/u_vtx_test", "u_vtx_test", RIGHT_SVC_LOOKUP, true)
    {
        wait_proc(pid, 20_000)
    } else {
        false
    };
    if test_ok {
        veltrix_uart::print("[vtx] PASS u_vtx_test\r\n");
    } else {
        veltrix_uart::print("[vtx] FAIL u_vtx_test\r\n");
        all_ok = false;
    }

    // 3. Spawn 3 simultaneous concurrent EL0 worker processes racing transfers & shared idempotency key!
    let w1 = spawn_disk_elf("/bin/u_vtx_worker", "u_vtx_w1", RIGHT_SVC_LOOKUP, true);
    let w2 = spawn_disk_elf("/bin/u_vtx_worker", "u_vtx_w2", RIGHT_SVC_LOOKUP, true);
    let w3 = spawn_disk_elf("/bin/u_vtx_worker", "u_vtx_w3", RIGHT_SVC_LOOKUP, true);
    let mut conc_ok = w1.is_some() && w2.is_some() && w3.is_some();
    for wp in [w1, w2, w3].into_iter().flatten() {
        if !wait_proc(wp, 20_000) {
            conc_ok = false;
        }
    }
    if conc_ok {
        veltrix_uart::print("[vtx] PASS concurrent_multiprocess_workers count=3\r\n");
    } else {
        veltrix_uart::print("[vtx] FAIL concurrent_multiprocess_workers\r\n");
        all_ok = false;
    }

    // 4. Drive live interactive V-Shell CLI exercising `vtx` commands over real UART RX!
    let shell_ok = if let Some(spid) =
        spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true)
    {
        sleep_ms(60);
        const CMDS: [&str; 12] = [
            "vtx status\n",
            "vtx login alice Alice-Vos-Key-001\n",
            "vtx whoami\n",
            "vtx balance alice VTX_TEST_TOK\n",
            "vtx balance bob VTX_TEST_TOK\n",
            "vtx balance carol VTX_TEST_TOK\n",
            "vtx transfer carol VTX_TEST_TOK 25 sh-xfer-1\n",
            "vtx freeze alice VTX_TEST_TOK 100 sh-frz-1\n",
            "vtx unfreeze alice VTX_TEST_TOK 50 sh-unfrz-1\n",
            "vtx asset info VTX_TEST_TOK\n",
            "vtx verify\n",
            "vtx audit 5\n",
        ];
        for c in CMDS.iter() {
            veltrix_uart::inject_rx(c.as_bytes());
            sleep_ms(140);
        }
        veltrix_uart::inject_rx(b"vtx logout\nexit\n");
        wait_proc(spid, 15_000)
    } else {
        false
    };
    if shell_ok {
        veltrix_uart::print("[vtx] PASS vshell_interactive_cli\r\n");
    } else {
        veltrix_uart::print("[vtx] FAIL vshell_interactive_cli\r\n");
        all_ok = false;
    }

    // 5. Live service crash-recovery test: kill `svc_vtx`, let `v_init` auto-restart it, then verify recovery!
    let restart_ok = if let Some(old_pid) = find_live_pid_by_name(b"svc_vtx") {
        let _ = kill_process(old_pid);
        // Trigger v_init supervision loop via a quick `v_shell` `services` or sleep + wait for new svc_vtx PID
        // Send a harmless ping to v_init indirectly via spawning a shell that prints `services`
        sleep_ms(100);
        if let Some(p_sh) = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(40);
            veltrix_uart::inject_rx(b"services\nexit\n");
            let _ = wait_proc(p_sh, 5_000);
        }
        // Trigger v_init IPC (run /bin/u_ext_hello) so v_init runs supervise_once() and restarts svc_vtx
        if let Some(p_sh2) = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(40);
            veltrix_uart::inject_rx(b"run /bin/u_ext_hello\nexit\n");
            let _ = wait_proc(p_sh2, 8_000);
        }
        sleep_ms(250);
        let new_pid = find_live_pid_by_name(b"svc_vtx");
        let restarted = matches!(new_pid, Some(np) if np != old_pid);
        let post_ok = if restarted {
            if let Some(rpid) =
                spawn_disk_elf("/bin/u_vtx_test", "u_vtx_rec", RIGHT_SVC_LOOKUP, true)
            {
                wait_proc(rpid, 15_000)
            } else {
                false
            }
        } else {
            false
        };
        restarted && post_ok
    } else {
        false
    };
    if restart_ok {
        veltrix_uart::print("[vtx] PASS live_service_crash_restart_recovery\r\n");
    } else {
        veltrix_uart::print("[vtx] FAIL live_service_crash_restart_recovery\r\n");
        all_ok = false;
    }

    // 6. Clean teardown & zero-leak audit
    if let Some(p) = log_pid {
        let _ = kill_process(p);
    }
    let _ = kill_process(init_pid);
    let _ = kill_process(vfs_pid);
    for slot in 1..32usize {
        if let Some(pi) = veltrix_sched::proc_info(slot) {
            if pi.state == 1 && pi.pid != 0 {
                let _ = kill_process(pi.pid);
            }
        }
    }
    sleep_ms(60);
    reap_dead();
    let (live_shm, live_pages) = shm_live_counts();
    let pmm_end = PhysAllocator::free_pages();
    let leak_ok = pmm_end >= pmm_start && live_shm == 0 && live_pages == 0;
    if leak_ok {
        veltrix_uart::print("[vtx] PASS teardown_zero_leak leaked=0\r\n");
    } else {
        veltrix_uart::print("[vtx] FAIL teardown_zero_leak\r\n");
        all_ok = false;
    }

    if all_ok {
        veltrix_uart::print("[vtx] VTX_ALL_PASS\r\n");
    } else {
        veltrix_uart::print("[vtx] VTX_FAIL\r\n");
    }
    all_ok
}
