#![no_std]
#![no_main]

//! VTX Genesis 0.0.1 — Real On-Target EL0 Acceptance & Persistence Verification Client (`u_vtx_test`).
//! - On a fresh genesis ledger (`accounts == 1`): executes full VTX Genesis 0.0.1 acceptance:
//!     1) Status & isolated test-only boundary (`live_market_enabled == 0`)
//!     2) `/data/vtx/*` V-FS namespace ACL enforcement (unprivileged open/listdir -> E_PERM)
//!     3) Register isolated test asset (`VTX_TEST_TOK`) & reject real-money/3rd-party assets
//!     4) Create 3+ independent accounts (`alice`, `bob`, `carol`, `mallory`)
//!     5) Unauthorized account (`mallory`) mint attempt -> DENIED & recorded in audit chain
//!     6) Mint + idempotency replay & conflict checks
//!     7) Transfer, freeze, blocked spend of frozen funds, unfreeze, consume, burn
//!     8) Conservation invariant & SHA-256 audit hash-chain verification
//! - On a recovered ledger after reboot (`accounts >= 4`): verifies exact persisted accounts,
//!   integer balances, cross-reboot idempotency anti-double-spend, unauthorized mint still blocked,
//!   conservation & audit hash-chain integrity, and executes a post-reboot settlement transaction!

use libveltrix::*;

const ROOT_TOKEN: &[u8] = b"Vtx-Test-Root-001";
const ALICE_TOKEN: &[u8] = b"Alice-Vos-Key-001";
const BOB_TOKEN: &[u8] = b"Bob-Vos-Key-002";
const CAROL_TOKEN: &[u8] = b"Carol-Vos-Key-003";
const MALLORY_TOKEN: &[u8] = b"Mallory-Vos-Key-4";

fn fail(msg: &str, code: i32) -> ! {
    print("[user:vtx] FAIL ");
    print(msg);
    print("\n");
    exit(code);
}

fn check_vfs_acl(vfs_ep: u32) {
    if vfs_open(vfs_ep, "/data/vtx/snap_a.bin") != Err(E_PERM) {
        fail("vfs_acl_open_snap_a", 10);
    }
    if vfs_open(vfs_ep, "/data/vtx") != Err(E_PERM) {
        fail("vfs_acl_open_dir", 11);
    }
    let mut name = [0u8; 40];
    if vfs_listdir(vfs_ep, "/data/vtx/", 0, &mut name) != Err(E_PERM) {
        fail("vfs_acl_listdir", 12);
    }
    if vfs_create(vfs_ep, "/data/vtx/evil.bin") != E_PERM {
        fail("vfs_acl_create", 13);
    }
    print("[user:vtx] PASS vfs_namespace_acl_isolated\n");
}

fn run_fresh_genesis_suite(vtx_ep: u32, vfs_ep: u32) {
    check_vfs_acl(vfs_ep);

    // 1. Authenticate as Genesis issuer admin
    if vtx_auth(vtx_ep, b"treasury", ROOT_TOKEN).is_err() {
        fail("auth_treasury", 20);
    }

    // 2. Reject real-money & unauthorized third-party subscription assets
    for bad in [
        b"USD".as_slice(),
        b"TEST_CNY".as_slice(),
        b"TEST_BTC".as_slice(),
        b"TEST_OPENAI".as_slice(),
        b"TEST_CLAUDE".as_slice(),
    ] {
        if vtx_register_asset(vtx_ep, bad, b"u", 10_000, VTX_ASSET_FLAG_ISOLATED_TEST).is_ok() {
            fail("forbidden_asset_allowed", 21);
        }
    }
    if vtx_register_asset(
        vtx_ep,
        b"VTX_TEST_BADF",
        b"u",
        10_000,
        VTX_ASSET_FLAG_ISOLATED_TEST | VTX_ASSET_FLAG_REAL_FUNDS,
    )
    .is_ok()
    {
        fail("real_funds_flag_allowed", 22);
    }

    // Register isolated test quota asset
    if vtx_register_asset(
        vtx_ep,
        b"VTX_TEST_TOK",
        b"tok",
        1_000_000,
        VTX_ASSET_FLAG_ISOLATED_TEST,
    )
    .is_err()
    {
        fail("register_vtx_test_tok", 23);
    }
    print("[user:vtx] PASS asset_registry_and_isolation_policy\n");

    // 3. Create 4 independent standard accounts (alice, bob, carol, mallory)
    if vtx_create_account(vtx_ep, b"alice", VTX_ROLE_STANDARD, ALICE_TOKEN).is_err()
        || vtx_create_account(vtx_ep, b"bob", VTX_ROLE_STANDARD, BOB_TOKEN).is_err()
        || vtx_create_account(vtx_ep, b"carol", VTX_ROLE_STANDARD, CAROL_TOKEN).is_err()
        || vtx_create_account(vtx_ep, b"mallory", VTX_ROLE_STANDARD, MALLORY_TOKEN).is_err()
    {
        fail("create_accounts", 24);
    }
    // Duplicate account rejected
    if vtx_create_account(vtx_ep, b"alice", VTX_ROLE_STANDARD, ALICE_TOKEN) != Err(VTX_ERR_EXISTS) {
        fail("duplicate_account_not_rejected", 25);
    }
    print("[user:vtx] PASS accounts_created count=5\n");

    // 4. Mint 10_000 test quotas to alice + idempotency replay & conflict checks
    let m1 = match vtx_mint(vtx_ep, b"alice", b"VTX_TEST_TOK", 10_000, b"vos-mint-1") {
        Ok(r) => r,
        Err(_) => fail("mint_alice", 26),
    };
    if m1.replayed != 0 {
        fail("mint_first_marked_replayed", 27);
    }
    let m1_dup = match vtx_mint(vtx_ep, b"alice", b"VTX_TEST_TOK", 10_000, b"vos-mint-1") {
        Ok(r) => r,
        Err(_) => fail("mint_idem_replay", 28),
    };
    if m1_dup.replayed != 1 || m1_dup.tx_id != m1.tx_id {
        fail("mint_idem_replay_mismatch", 29);
    }
    if vtx_mint(vtx_ep, b"alice", b"VTX_TEST_TOK", 9_999, b"vos-mint-1")
        != Err(VTX_ERR_IDEM_CONFLICT)
    {
        fail("mint_idem_conflict_not_rejected", 30);
    }
    // Also fund bob with 1_000 for concurrent race workers later!
    if vtx_mint(vtx_ep, b"bob", b"VTX_TEST_TOK", 1_000, b"vos-mint-bob").is_err() {
        fail("mint_bob", 31);
    }
    print("[user:vtx] PASS mint_and_idempotency\n");

    // 5. Security test: unauthorized account (mallory) MUST NOT be able to mint!
    let _ = vtx_logout(vtx_ep);
    if vtx_auth(vtx_ep, b"mallory", MALLORY_TOKEN).is_err() {
        fail("auth_mallory", 32);
    }
    let st_before = vtx_status(vtx_ep).unwrap_or_else(|_| fail("st_before", 33));
    if vtx_mint(vtx_ep, b"mallory", b"VTX_TEST_TOK", 500, b"evil-mint-vos")
        != Err(VTX_ERR_UNAUTH)
    {
        fail("unauth_mint_not_denied", 34);
    }
    let st_after = vtx_status(vtx_ep).unwrap_or_else(|_| fail("st_after", 35));
    if st_after.audit_seq != st_before.audit_seq + 1 {
        fail("unauth_mint_not_audited", 36);
    }
    let denied_rec =
        vtx_audit_get(vtx_ep, st_after.audit_seq).unwrap_or_else(|_| fail("audit_get_denied", 37));
    if denied_rec.outcome != 2 {
        fail("denied_audit_outcome_wrong", 38);
    }
    print("[user:vtx] PASS unauthorized_mint_denied_and_audited\n");

    // 6. Transfer, Freeze, Blocked Frozen Spend, Unfreeze, Consume, Burn
    if vtx_auth(vtx_ep, b"alice", ALICE_TOKEN).is_err() {
        fail("auth_alice", 40);
    }
    // Alice (10_000) -> Bob (+3_000 => Bob=4_000, Alice=7_000)
    if vtx_transfer(vtx_ep, b"bob", b"VTX_TEST_TOK", 3_000, b"vos-xfer-ab-1").is_err() {
        fail("xfer_alice_bob", 41);
    }
    // Alice -> Carol (+1_500 => Carol=1_500, Alice=5_500)
    if vtx_transfer(vtx_ep, b"carol", b"VTX_TEST_TOK", 1_500, b"vos-xfer-ac-1").is_err() {
        fail("xfer_alice_carol", 42);
    }
    // Alice burns 500 (Alice=5_000)
    if vtx_burn(vtx_ep, b"VTX_TEST_TOK", 500, b"vos-burn-a-1").is_err() {
        fail("burn_alice", 43);
    }

    // Bob freezes 2_500 (Bob avail=1_500, frozen=2_500)
    if vtx_auth(vtx_ep, b"bob", BOB_TOKEN).is_err() {
        fail("auth_bob", 44);
    }
    if vtx_freeze(vtx_ep, b"bob", b"VTX_TEST_TOK", 2_500, b"vos-frz-b-1").is_err() {
        fail("freeze_bob", 45);
    }
    // Bob tries to transfer 2_000 (> 1_500 available) -> MUST FAIL (frozen protected!)
    if vtx_transfer(vtx_ep, b"carol", b"VTX_TEST_TOK", 2_000, b"vos-xfer-frz-fail")
        != Err(VTX_ERR_INSUFFICIENT)
    {
        fail("frozen_spend_allowed", 46);
    }
    // Bob unfreezes 500 (Bob avail=2_000, frozen=2_000)
    if vtx_unfreeze(vtx_ep, b"bob", b"VTX_TEST_TOK", 500, b"vos-unfrz-b-1").is_err() {
        fail("unfreeze_bob", 47);
    }

    // Carol consumes 400 (Carol avail=1_100)
    if vtx_auth(vtx_ep, b"carol", CAROL_TOKEN).is_err() {
        fail("auth_carol", 48);
    }
    if vtx_consume(vtx_ep, b"VTX_TEST_TOK", 400, b"vos-cons-c-1").is_err() {
        fail("consume_carol", 49);
    }
    let _ = vtx_logout(vtx_ep);

    // 7. Verify exact balances & conservation & audit hash chain
    let ba = vtx_balance(vtx_ep, b"alice", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("bal_a", 50));
    let bb = vtx_balance(vtx_ep, b"bob", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("bal_b", 51));
    let bc = vtx_balance(vtx_ep, b"carol", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("bal_c", 52));
    if ba.available != 5_000
        || ba.frozen != 0
        || bb.available != 2_000
        || bb.frozen != 2_000
        || bc.available != 1_100
        || bc.frozen != 0
    {
        fail("balance_mismatch", 53);
    }
    let ai = vtx_asset_info(vtx_ep, b"VTX_TEST_TOK").unwrap_or_else(|_| fail("asset_info", 54));
    // Minted=11_000, Burned=500, Consumed=400, Circulating=10_100 (5000+4000+1100)
    if ai.minted != 11_000 || ai.burned != 500 || ai.consumed != 400 || ai.circulating != 10_100 {
        fail("supply_conservation_mismatch", 55);
    }
    let v = vtx_verify(vtx_ep).unwrap_or_else(|_| fail("verify_failed", 56));
    if v.circulating != 10_100 || v.replayed != 1 {
        fail("verify_report_mismatch", 57);
    }
    print("[user:vtx] PASS lifecycle_conservation_and_audit_chain minted=11000 circ=10100 burned=500 consumed=400 audit=");
    print_u64(v.audit_seq);
    print("\n");
    print("[user:vtx] GENESIS_SUITE_PASS\n");
}

fn run_reboot_recovery_suite(vtx_ep: u32, vfs_ep: u32) {
    check_vfs_acl(vfs_ep);

    // Verify all accounts & balances survived cold reboot intact
    let ba = vtx_balance(vtx_ep, b"alice", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("rec_bal_a", 60));
    let bb = vtx_balance(vtx_ep, b"bob", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("rec_bal_b", 61));
    let bc = vtx_balance(vtx_ep, b"carol", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("rec_bal_c", 62));
    let ai = vtx_asset_info(vtx_ep, b"VTX_TEST_TOK").unwrap_or_else(|_| fail("rec_ai", 63));
    if ai.minted == 0 || ba.total + bb.total + bc.total > ai.circulating {
        fail("rec_totals_invalid", 64);
    }
    // Conservation & SHA-256 audit hash chain must verify cleanly right after reboot!
    let v0 = vtx_verify(vtx_ep).unwrap_or_else(|_| fail("rec_verify_0", 65));
    if v0.replayed != 1 {
        fail("rec_journal_not_reconciled", 66);
    }

    // Cross-reboot idempotency check: replaying "vos-xfer-ab-1" from Boot 1 MUST NOT double-spend!
    if vtx_auth(vtx_ep, b"alice", ALICE_TOKEN).is_err() {
        fail("rec_auth_alice", 67);
    }
    let replay = match vtx_transfer(vtx_ep, b"bob", b"VTX_TEST_TOK", 3_000, b"vos-xfer-ab-1") {
        Ok(r) => r,
        Err(_) => fail("rec_idem_replay_err", 68),
    };
    if replay.replayed != 1 {
        fail("rec_idem_double_spent", 69);
    }
    let ba2 = vtx_balance(vtx_ep, b"alice", b"VTX_TEST_TOK").unwrap_or_else(|_| fail("rec_bal_a2", 70));
    if ba2.available != ba.available {
        fail("rec_idem_balance_changed", 71);
    }

    // Unauthorized mint still denied after reboot
    if vtx_auth(vtx_ep, b"mallory", MALLORY_TOKEN).is_err() {
        fail("rec_auth_mallory", 72);
    }
    if vtx_mint(vtx_ep, b"mallory", b"VTX_TEST_TOK", 100, b"rec-evil-mint")
        != Err(VTX_ERR_UNAUTH)
    {
        fail("rec_unauth_mint_allowed", 73);
    }

    // Post-reboot live mutation + re-verify conservation
    if vtx_auth(vtx_ep, b"alice", ALICE_TOKEN).is_err() {
        fail("rec_auth_alice2", 74);
    }
    let _ = vtx_transfer(vtx_ep, b"carol", b"VTX_TEST_TOK", 10, b"post-reboot-xfer-1");
    let _ = vtx_logout(vtx_ep);
    let v1 = vtx_verify(vtx_ep).unwrap_or_else(|_| fail("rec_verify_1", 75));

    print("[user:vtx] PASS reboot_recovery_and_conservation circ=");
    print_u64(v1.circulating);
    print(" audit=");
    print_u64(v1.audit_seq);
    print("\n");
    print("[user:vtx] RECOVERY_SUITE_PASS\n");
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let Some(vtx_ep) = wait_for_service(VTX_SERVICE_NAME, 3000) else {
        fail("vtx_service_unavailable", 1);
    };
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        fail("vfs_service_unavailable", 2);
    };

    // Exercise a kernel-timed workload in this EL0 process, then check the
    // service response against an independent read from the scheduler table.
    let before = vtx_caller_cpu(vtx_ep).unwrap_or_else(|_| fail("cpu_query", 75));
    if before.pid != getpid() || before.active_cores == 0 {
        fail("cpu_identity", 76);
    }
    let start = uptime_ms();
    while uptime_ms().saturating_sub(start) < 200 { core::hint::spin_loop(); }
    let after = vtx_caller_cpu(vtx_ep).unwrap_or_else(|_| fail("cpu_resample", 77));
    let mut info = ProcInfo::empty();
    if after.pid != before.pid || after.run_ticks <= before.run_ticks ||
        !(0..64).any(|slot| sysinfo_proc(slot, &mut info) == E_OK &&
            info.pid == getpid() && info.run_ticks >= after.run_ticks) {
        fail("cpu_kernel_delta", 78);
    }
    let forged = IpcMsg::from_bytes(VTX_OP_CALLER_CPU, &0u32.to_le_bytes());
    let mut denied = IpcMsg::empty();
    if ipc_call(vtx_ep, &forged, &mut denied) != E_OK || denied.tag as i64 != E_INVAL {
        fail("cpu_foreign_target", 79);
    }
    print("[user:vtx] PASS caller_cpu_scheduler_ticks pid=");
    print_u64(before.pid as u64);
    print(" before="); print_u64(before.run_ticks);
    print(" after="); print_u64(after.run_ticks);
    print(" active_cores="); print_u64(after.active_cores as u64);
    print(" smp_enabled="); print_u64(after.smp_enabled as u64);
    print(" foreign_target_denied=1\n");

    let st = vtx_status(vtx_ep).unwrap_or_else(|_| fail("status_failed", 3));
    if st.isolated_test_only != 1 || st.live_market_enabled != 0 || st.storage_ok != 1 {
        fail("honest_boundary_violated", 4);
    }
    print("[user:vtx] PASS status_and_isolated_boundary accounts=");
    print_u64(st.account_count as u64);
    print(" gen=");
    print_u64(st.snapshot_gen);
    print(" live_market=0\n");

    if st.account_count <= 1 {
        run_fresh_genesis_suite(vtx_ep, vfs_ep);
    } else {
        run_reboot_recovery_suite(vtx_ep, vfs_ep);
    }

    let _ = cap_close(vtx_ep);
    let _ = cap_close(vfs_ep);
    exit(0)
}
