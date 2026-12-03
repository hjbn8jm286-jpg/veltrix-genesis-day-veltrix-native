#![no_std]
#![no_main]

//! Foundation F03 — External ELF64 user program (`/bin/u_ext_calc`) that invokes disk-loaded
//! Nexus services (`veltrix.kv` & `veltrix.echo`) and verifies full end-to-end integration.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(kv) = wait_for_service("veltrix.kv", 2000) else {
        print("[ext:calc] FAIL no kv\n");
        exit(1);
    };
    let Some(echo) = wait_for_service("veltrix.echo", 2000) else {
        print("[ext:calc] FAIL no echo\n");
        exit(2);
    };

    // PUT ext_key=42 into veltrix.kv (OP_PUT = 2)
    let req = IpcMsg::from_bytes(2, b"ext_key=42");
    let mut rep = IpcMsg::empty();
    if ipc_call(kv, &req, &mut rep) != E_OK || rep.as_bytes() != b"OK" {
        print("[ext:calc] FAIL kv put\n");
        exit(3);
    }

    // GET ext_key (OP_GET = 3)
    let req2 = IpcMsg::from_bytes(3, b"ext_key");
    let mut rep2 = IpcMsg::empty();
    if ipc_call(kv, &req2, &mut rep2) != E_OK || rep2.as_bytes() != b"42" {
        print("[ext:calc] FAIL kv get\n");
        exit(4);
    }

    // ECHO check (svc_echo prefixes "echo:")
    let req3 = IpcMsg::from_bytes(1, b"external_elf_ok");
    let mut rep3 = IpcMsg::empty();
    if ipc_call(echo, &req3, &mut rep3) != E_OK || rep3.as_bytes() != b"echo:external_elf_ok" {
        print("[ext:calc] FAIL echo\n");
        exit(5);
    }

    print("[ext:calc] ALL_PASS kv=42 echo=external_elf_ok pid=");
    print_u64(getpid() as u64);
    print("\n");
    exit(0)
}
