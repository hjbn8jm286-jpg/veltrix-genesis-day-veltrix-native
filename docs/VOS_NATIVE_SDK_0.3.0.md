# VOS Native SDK 0.3.0 — HORIZON

Version: `0.3.0-horizon` (`libveltrix::sdk::VOS_SDK_VERSION`)
Target: `aarch64-unknown-none` (EL0 ARM64 ELF64, strict W^X, zero webview/host proxy)

## 1. Subsystem Maturity Matrix (Honest Status)

| Module | Underlying Service | Maturity | Notes |
| --- | --- | --- | --- |
| `vid` | `kernel:sysinfo` | **Native** | Live PID, kernel version/codename, monotonic `uptime_ms()` |
| `vipc` | `kernel:nexus` | **Native** | Capability-gated synchronous IPC + zero-copy V-SHM |
| `vevent` | `veltrix.wm` | **Native** | Typed key, pointer, scroll, focus, theme, resize and close events |
| `vpermission` | `kernel:cspace+vfs` | **Native** | Capability attenuation (`cap_derive`), right bits, VFS ACLs |
| `vaudit` | `veltrix.log` | **Native** | Persistent syslog & VTX SHA-256 hash-chained journal |
| `vdrive` | `veltrix.vfs` | **Native** | `VFS0` RO boot disk + `VFSW` RW persistent volume (`/data`) |
| V-Vault domain services | `veltrix.vmail` / `veltrix.aurum` | **Native** | V-Mail and AURUM expose separate domain-specific vault operations. A general V-Vault client interface remains open. |
| `vpackage` | `veltrix.pkg` | **Native** | `VPK1` Ed25519-signed apps, live install/upgrade/rollback/HTTP pull |
| `vtheme` | `veltrix.wm` | **Native** | Dark/Light `ThemeTokens` + live `WM_EVT_THEME_CHANGED` |
| `vfederation` | `veltrix.federation` | **Native** | Node discovery, Ed25519 mutual auth, Treaty policy, ciphertext relay |
| `ui` (`NativeWindow`) | `libveltrix::ui` + `veltrix.wm` | **Native** | Shared `VFN1` AA CJK/Latin font, Pinyin IME, widgets, clipboard, FilePicker |
| `vmedia` | `veltrix.media` | **Experimental** | VirtIO-Sound PCM audio, compositor screen capture, RGB565 buffers (no physical webcam hardware) |
| `vgroup_mls` | `veltrix.vmail` | **Unimplemented** | Explicitly returns `E_NOSYS` — never faked |

## 2. Building an External App Outside `userspace/`

See the complete working template at `sdk/templates/sdk_horizon_demo/`:

```rust
#![no_std]
#![no_main]

use libveltrix::sdk::{vaudit, vdrive, vid, VOS_SDK_VERSION};
use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    // Use vdrive / vpackage / NativeWindow / etc.
    let _ = vaudit::record(LOG_LEVEL_INFO, "hello from external VPK app");
    exit(0)
}
```

Compile to ELF64 AArch64:

```bash
sdk/bin/veltrix-build-app sdk/templates/sdk_horizon_demo
```

Package & sign with the repository Ed25519 development key (`target/keys/vpk_dev_ed25519.key`, never packed into `bootfs.img` — only the 32-byte verifying key `/boot/vpk_trust.pub` ships inside the OS):

```bash
python3 scripts/mkvpk.py \
  --id sdk_horizon_demo \
  --version 1 \
  --elf sdk/templates/sdk_horizon_demo/target/aarch64-unknown-none/release/sdk_horizon_demo \
  --out target/vpk/sdk_horizon_demo_v1.vpk
```

## 3. Live Installation & Upgrade Without Rebuilding `bootfs.img`

Serve `target/vpk/` over HTTP or drop a `.vpk` into `/data/inbox/`, then from `v_shell` or `u_pkg_gui`:

```text
veltrix> pkg pull 10.0.2.2 8088 /sdk_horizon_demo_v1.vpk
veltrix> pkg run sdk_horizon_demo
veltrix> pkg pull 10.0.2.2 8088 /sdk_horizon_demo_v2.vpk
veltrix> pkg rollback sdk_horizon_demo
```

- Tampered `.vpk` packages fail SHA-256 / Ed25519 strict verification (`E_PERM = -4`) and are never written to `/data/app/<id>/cur.elf`.
- App data stored under `/data/ad/<id>.dat` is preserved across both upgrades and rollbacks.

## Receiving native window events

Use `libveltrix::sdk::vevent::poll(&mut window)` to read one event from the guest compositor. The managed window applies close, resize and theme events before returning. An empty queue returns `None`. New event kinds preserve their wire fields in `Event::Unknown`. The VTX ledger uses this API for pointer input and redraws.

```rust
use libveltrix::sdk::vevent::{poll, Event};
while let Some(event) = poll(&mut window) {
    match event {
        Event::PointerDown { x, y, .. } => handle_click(x, y),
        Event::Scroll { delta_y, .. } => scroll(delta_y),
        _ => {}
    }
}
```
