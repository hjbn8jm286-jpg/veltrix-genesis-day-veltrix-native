#![no_std]
#![no_main]

//! Foundation F03 — External ELF64 user program loaded from VirtIO boot disk (`/bin/u_ext_hello`).
//! Modifying this binary & repacking `bootfs.img` changes output WITHOUT rebuilding the kernel!

use libveltrix::*;

const EXT_TAG: &str = match option_env!("VELTRIX_EXT_HELLO_TAG") {
    Some(s) => s,
    None => "EXT_V1_ORIGINAL",
};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[ext:hello] loaded_from_disk tag=");
    print(EXT_TAG);
    print(" pid=");
    print_u64(getpid() as u64);
    print(" uptime=");
    print_u64(uptime_ms());
    print("\n");
    exit(0)
}
