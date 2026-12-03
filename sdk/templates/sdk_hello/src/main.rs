#![no_std]
#![no_main]

//! Veltrix OS 0.1.0 Native SDK Sample Application (`sdk_hello`).
//! Demonstrates building an external AArch64 ELF64 binary outside the kernel workspace,
//! installing it via `pkg install`, and invoking live OS services (`veltrix.log`, `SYS_SYSINFO`).

use libveltrix::*;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let mut vi = VersionInfo::empty();
    let _ = sysinfo_version(&mut vi);
    print("[sdk:hello] Veltrix Native SDK 0.1.0 app running on OS ");
    print(cstr_slice(&vi.version));
    print(" (");
    print(cstr_slice(&vi.codename));
    print(") pid=");
    print_u64(getpid() as u64);
    print(" uptime_ms=");
    print_u64(uptime_ms());
    print("\n");

    if let Some(log_ep) = wait_for_service("veltrix.log", 200) {
        let _ = syslog(log_ep, LOG_LEVEL_INFO, "sdk_hello executed cleanly");
    }
    exit(0)
}
