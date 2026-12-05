# SOVEREIGNTY S0 baseline (2026-12-05)

Status of this branch: `sovereignty-0.4.0`, forked from HORIZON `12237cc`. GENESIS DAY was not moved. Other agents' dirty trees were not merged.

| Line | Path | HEAD | Tag / note |
|---|---|---|---|
| HORIZON native tip | `~/Veltrix-Horizon-Continue/Veltrix-Native` | `12237cc` | clean `horizon-0.3.0`; package commit `9c81ddb` is the parent |
| GENESIS DAY | `~/Veltrix-Genesis-Day/Veltrix-Native` | `5365c0004b669696c9b72ffbcb8c16b4c996bff5` | `v0.2.0-genesis-day-preview`, `native-qemu` |
| CIVITAS native | `~/Veltrix-Concordia/Veltrix-Native` | `dc8ab3f` | `civitas-0.9.0`; AURUM ops reserved at 40..47 |
| CIVITAS federation | `~/Veltrix-Concordia/veltrix-federation` | `90d0031` | host RSFA + SBA already exist; do not rewrite |
| Phase 7 | `~/Veltrix-Phase7/{Veltrix-Native,veltrix-federation}` | `14d626b` / `da8faed` | global mail, clean |
| SYMBIOSIS | `~/Veltrix-Symbiosis/Veltrix-Native` | `0ff17b8` | `v0.8.0-symbiosis-vos-native`, `native-cli` |
| AURUM IV | `~/Veltrix-AURUM-Master` | `f4d77a0` | `civitas-0.9.0`; `v0.7.1-unificatio` is an ancestor, not this HEAD. The charter's `db23640` is not this HEAD |
| MERCATUS | `~/Veltrix-Mercatus/Veltrix-Native` | `5365c00` | dirty `Cargo.lock` and `crates/abi/src/lib.rs`; left untouched. `live_market=0` |
| V-Lens CONGRESSUS | `~/Veltrix-Congressus/ScreenLens` | `ecbfae2` | `v0.0.6-congressus` |
| Foundation anchor | `~/Documents/ChatGPT/Veltrix-Native` | `835b6bd` | `v0.0.5-foundation`; iCloud Documents, not the integration base |

This branch adds an RSFA domain registry and EL0 `svc_federation` ops 48..54. `FED_CAP_ALL` does not include `FED_CAP_DOMAIN_CREATE`.

QEMU proof, one VM, two extra EL0 processes, same data disk across a PSCI reboot (`reports/sovereignty-domain-qemu.txt`):

- public root `6b00f17a6d07cbbb0fc6424d40a4b49b`
- private child `26311cd976206a38c29c675e604881e8`, created by `u_domain_child`
- parent shell `domain read` returned permission denied
- `u_domain_outsider`, holding only status capability, printed `OUTSIDER_HIDDEN`
- after reboot the public root was still discoverable and the private read was still denied

The later two-node proof is in `docs/sovereignty/DELIVERY.md`. It covers the public catalog, private hiding, restrict, lateral treaty, wire cut, and reboot. A separate two-node AURUM run covers the 1:1 bind and private chat. The slice stays `native-component`, not `native-live`. MLS on EL0 remains `E_NOSYS`. `production_clearance=false`. Bridge VM tunnels, VTX hiring, and a three-agent V-Lens meeting were not claimed.
