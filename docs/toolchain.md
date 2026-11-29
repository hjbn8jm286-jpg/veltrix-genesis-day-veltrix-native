# Toolchain — QEMU without system Homebrew

## Problem

This machine had no `brew` on PATH. UTM’s bundled `qemu-system-aarch64` is a
dylib loader stub, not a standalone binary.

## Solution used

1. Download Homebrew **bottle** tarballs for `qemu` and runtime deps
   (capstone, glib, gnutls, …) into `~/Veltrix-Native-tools/`.
2. Extract into a private cellar; link `opt` under a **19-byte** prefix
   `/Users/dangzihao/hb` (matches `@@HOMEBREW_PREFIX@@` length).
3. Link formula versions under `/Users/dangzihao/hc` (matches
   `@@HOMEBREW_CELLAR@@`).
4. Binary-patch Mach-O / dylib placeholders; **ad-hoc codesign** with
   `com.apple.security.hypervisor`.
5. Use EDK2 firmware from the same qemu bottle (or UTM Resources).

## Resolve at runtime

`scripts/env.sh` picks the first existing:

- `~/Veltrix-Native-tools/cellar/qemu/*/bin/qemu-system-aarch64`
- `third_party/edk2-aarch64-code.fd` / `edk2-arm-vars.fd`

## Rust

- `rust-toolchain.toml`: stable + `aarch64-unknown-uefi`
- `uefi` crate `0.33`
