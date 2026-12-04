//! Comprehensive host acceptance test suite for VTX Genesis 0.0.1:
//! 1. Unit tests: unique identities, asset registry, double-entry mint/transfer/freeze/unfreeze/consume/burn,
//!    idempotency replay & conflict detection, zero-amount / self-transfer / overflow rejections.
//! 2. Concurrency tests: multi-threaded race on shared balances & duplicate idempotency keys proving
//!    zero negative balances, zero double-spend, exact total conservation, and unbroken audit hash chain.
//! 3. Fault / crash recovery tests: clean reopen, corrupted primary snapshot A -> fallback to B,
//!    WAL-only recovery, torn WAL tail truncation, and tampered audit record detection.
//! 4. Security tests: unauthorized mint/register_asset denial + audit logging, cross-account spend block,
//!    frozen-funds spend block, forbidden real-money & 3rd-party subscription asset rejection,
//!    and static source audit proving zero floating-point types in core settlement code.

#![cfg(feature = "std")]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use veltrix_abi::{
    VTX_ASSET_FLAG_ISOLATED_TEST, VTX_ASSET_FLAG_REAL_FUNDS, VTX_ASSET_FLAG_THIRD_PARTY_SUB,
};
use veltrix_vtx::{
    AccountRole, AuditOp, AuditOutcome, VtxEngine, VtxError, VtxLedger, VTX_LIVE_MARKET_ENABLED,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_ledger_dir(tag: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("vtx_genesis_test_{tag}_{pid}_{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn unit_full_lifecycle_three_accounts_double_entry_and_conservation() {
    assert!(!VTX_LIVE_MARKET_ENABLED);
    let dir = temp_ledger_dir("lifecycle");
    let eng = VtxEngine::open(&dir).unwrap();

    let treasury_id = eng
        .bootstrap_genesis(b"treasury", b"Treasury-Root-Secret-01")
        .unwrap();
    let alice = eng
        .create_account(
            treasury_id,
            b"alice",
            AccountRole::Standard,
            b"Alice-Auth-Secret-01",
        )
        .unwrap();
    let bob = eng
        .create_account(
            treasury_id,
            b"bob",
            AccountRole::Standard,
            b"Bob-Auth-Secret-02",
        )
        .unwrap();
    let carol = eng
        .create_account(
            treasury_id,
            b"carol",
            AccountRole::Standard,
            b"Carol-Auth-Secret-03",
        )
        .unwrap();

    // Unique identities & fingerprints
    assert_ne!(alice.account_id, bob.account_id);
    assert_ne!(bob.account_id, carol.account_id);
    assert_ne!(alice.identity_fingerprint, bob.identity_fingerprint);
    assert_ne!(bob.identity_fingerprint, carol.identity_fingerprint);

    // Duplicate account code rejected
    assert_eq!(
        eng.create_account(
            treasury_id,
            b"alice",
            AccountRole::Standard,
            b"Other-Secret-999"
        )
        .unwrap_err(),
        VtxError::AlreadyExists
    );

    // Register isolated test asset
    let asset = eng
        .register_asset(
            treasury_id,
            b"VTX_TEST_TOK",
            b"tok",
            1_000_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        )
        .unwrap();

    // Mint 10_000 to Alice
    let r_mint = eng
        .mint(treasury_id, alice.account_id, asset.asset_id, 10_000, b"mint-001")
        .unwrap();
    assert!(!r_mint.replayed);

    // Idempotency replay returns same receipt without double minting
    let r_mint_dup = eng
        .mint(treasury_id, alice.account_id, asset.asset_id, 10_000, b"mint-001")
        .unwrap();
    assert!(r_mint_dup.replayed);
    assert_eq!(r_mint_dup.tx_id, r_mint.tx_id);

    // Idempotency conflict with different amount rejected
    assert_eq!(
        eng.mint(treasury_id, alice.account_id, asset.asset_id, 9_999, b"mint-001")
            .unwrap_err(),
        VtxError::IdempotencyConflict
    );

    // Transfer Alice -> Bob 3_500, Bob -> Carol 1_200
    eng.transfer(
        alice.account_id,
        alice.account_id,
        bob.account_id,
        asset.asset_id,
        3_500,
        b"xfer-a-b-1",
    )
    .unwrap();
    eng.transfer(
        bob.account_id,
        bob.account_id,
        carol.account_id,
        asset.asset_id,
        1_200,
        b"xfer-b-c-1",
    )
    .unwrap();

    // Freeze 1_000 in Bob's wallet (Bob now has avail=1_300, frozen=1_000)
    eng.freeze(
        bob.account_id,
        bob.account_id,
        asset.asset_id,
        1_000,
        b"frz-b-1",
    )
    .unwrap();
    let bob_bal = eng.balance(bob.account_id, asset.asset_id).unwrap();
    assert_eq!(bob_bal.available, 1_300);
    assert_eq!(bob_bal.frozen, 1_000);
    assert_eq!(bob_bal.total, 2_300);

    // Spending frozen funds must fail
    assert_eq!(
        eng.transfer(
            bob.account_id,
            bob.account_id,
            carol.account_id,
            asset.asset_id,
            1_500,
            b"xfer-b-c-over",
        )
        .unwrap_err(),
        VtxError::InsufficientBalance
    );

    // Unfreeze 400 (Bob now avail=1_700, frozen=600)
    eng.unfreeze(
        bob.account_id,
        bob.account_id,
        asset.asset_id,
        400,
        b"unfrz-b-1",
    )
    .unwrap();

    // Consume 500 from Carol, Burn 300 from Alice
    eng.consume(
        carol.account_id,
        carol.account_id,
        asset.asset_id,
        500,
        b"cons-c-1",
    )
    .unwrap();
    eng.burn(
        alice.account_id,
        alice.account_id,
        asset.asset_id,
        300,
        b"burn-a-1",
    )
    .unwrap();

    let a_bal = eng.balance(alice.account_id, asset.asset_id).unwrap();
    let b_bal = eng.balance(bob.account_id, asset.asset_id).unwrap();
    let c_bal = eng.balance(carol.account_id, asset.asset_id).unwrap();
    assert_eq!(a_bal.available, 6_200);
    assert_eq!(b_bal.available, 1_700);
    assert_eq!(b_bal.frozen, 600);
    assert_eq!(c_bal.available, 700);

    // Total minted = 10_000; circulating = 6_200 + 2_300 + 700 = 9_200; consumed = 500; burned = 300
    assert_eq!(a_bal.total + b_bal.total + c_bal.total, 9_200);
    let a_def = eng.find_asset_by_symbol(b"VTX_TEST_TOK").unwrap();
    assert_eq!(a_def.total_minted, 10_000);
    assert_eq!(a_def.total_consumed, 500);
    assert_eq!(a_def.total_burned, 300);
    assert_eq!(a_def.circulating_supply, 9_200);

    let cons = eng.verify_conservation().unwrap();
    assert!(cons.journal_reconciled);
    assert_eq!(cons.total_circulating_all_assets, 9_200);

    let aud = eng.verify_audit_chain().unwrap();
    assert!(aud.records_verified >= 10);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn security_unauthorized_mint_forbidden_assets_cross_spend_and_overflow() {
    let dir = temp_ledger_dir("security");
    let eng = VtxEngine::open(&dir).unwrap();
    let treasury_id = eng
        .bootstrap_genesis(b"treasury", b"Root-Token-Sec-01")
        .unwrap();
    let alice = eng
        .create_account(
            treasury_id,
            b"alice",
            AccountRole::Standard,
            b"Alice-Token-Sec-01",
        )
        .unwrap();
    let bob = eng
        .create_account(
            treasury_id,
            b"bob",
            AccountRole::Standard,
            b"Bob-Token-Sec-02",
        )
        .unwrap();
    let auditor = eng
        .create_account(
            treasury_id,
            b"auditor",
            AccountRole::Auditor,
            b"Audit-Token-Sec-03",
        )
        .unwrap();

    // Forbidden real-money and unauthorized third-party subscription assets must ALL be rejected!
    for bad_sym in [
        b"USD".as_slice(),
        b"VTX_TEST_USD".as_slice(),
        b"TEST_CNY".as_slice(),
        b"TEST_BTC".as_slice(),
        b"VTX_TEST_ETH".as_slice(),
        b"TEST_USDT".as_slice(),
        b"TEST_OPENAI_TOK".as_slice(),
        b"TEST_CLAUDE_Q".as_slice(),
        b"TEST_CURSOR_Q".as_slice(),
        b"TEST_DEEPSEEK".as_slice(),
        b"TEST_GROK_Q".as_slice(),
        b"TEST_STRIPE".as_slice(),
        b"NO_PREFIX_TOK".as_slice(),
    ] {
        let res = eng.register_asset(
            treasury_id,
            bad_sym,
            b"unit",
            1_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        );
        assert!(
            matches!(res, Err(VtxError::ForbiddenAsset) | Err(VtxError::InvalidInput)),
            "expected forbidden/invalid for {:?}",
            core::str::from_utf8(bad_sym)
        );
    }

    // Forbidden flags rejected even on otherwise valid TEST_ symbol
    assert_eq!(
        eng.register_asset(
            treasury_id,
            b"VTX_TEST_FLAG1",
            b"unit",
            1_000,
            VTX_ASSET_FLAG_ISOLATED_TEST | VTX_ASSET_FLAG_REAL_FUNDS,
        )
        .unwrap_err(),
        VtxError::ForbiddenAsset
    );
    assert_eq!(
        eng.register_asset(
            treasury_id,
            b"VTX_TEST_FLAG2",
            b"unit",
            1_000,
            VTX_ASSET_FLAG_ISOLATED_TEST | VTX_ASSET_FLAG_THIRD_PARTY_SUB,
        )
        .unwrap_err(),
        VtxError::ForbiddenAsset
    );
    assert_eq!(
        eng.register_asset(treasury_id, b"VTX_TEST_FLAG3", b"unit", 1_000, 0)
            .unwrap_err(),
        VtxError::ForbiddenAsset
    );

    // Valid isolated test asset
    let asset = eng
        .register_asset(
            treasury_id,
            b"VTX_TEST_Q",
            b"unit",
            5_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        )
        .unwrap();

    // Unauthorized Standard account cannot mint!
    let before_seq = eng.status().audit_seq;
    assert_eq!(
        eng.mint(alice.account_id, alice.account_id, asset.asset_id, 100, b"evil-mint-1")
            .unwrap_err(),
        VtxError::Unauthorized
    );
    // Denied attempt MUST be recorded in immutable audit chain
    let denied_rec = eng.get_audit_record(before_seq + 1).unwrap();
    assert_eq!(denied_rec.op, AuditOp::Mint);
    assert_eq!(denied_rec.outcome, AuditOutcome::Denied);
    assert_eq!(denied_rec.actor_account_id, alice.account_id);

    // Unauthorized Auditor account cannot mint or transfer
    assert_eq!(
        eng.mint(auditor.account_id, bob.account_id, asset.asset_id, 100, b"evil-mint-2")
            .unwrap_err(),
        VtxError::Unauthorized
    );

    // Unauthorized Standard account cannot register assets or create accounts
    assert_eq!(
        eng.register_asset(
            alice.account_id,
            b"VTX_TEST_EVIL",
            b"unit",
            1_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        )
        .unwrap_err(),
        VtxError::Unauthorized
    );
    assert_eq!(
        eng.create_account(
            alice.account_id,
            b"sybil",
            AccountRole::IssuerAdmin,
            b"Sybil-Token-01",
        )
        .unwrap_err(),
        VtxError::Unauthorized
    );

    // Supply cap enforcement
    assert_eq!(
        eng.mint(treasury_id, alice.account_id, asset.asset_id, 5_001, b"over-cap")
            .unwrap_err(),
        VtxError::SupplyCapExceeded
    );

    // Fund Alice with 1_000; Bob cannot steal Alice's funds or consume/burn/freeze Alice's wallet
    eng.mint(treasury_id, alice.account_id, asset.asset_id, 1_000, b"fund-a")
        .unwrap();
    assert_eq!(
        eng.transfer(
            bob.account_id,
            alice.account_id,
            bob.account_id,
            asset.asset_id,
            100,
            b"steal-1",
        )
        .unwrap_err(),
        VtxError::Unauthorized
    );
    assert_eq!(
        eng.consume(bob.account_id, alice.account_id, asset.asset_id, 100, b"steal-2")
            .unwrap_err(),
        VtxError::Unauthorized
    );
    assert_eq!(
        eng.burn(bob.account_id, alice.account_id, asset.asset_id, 100, b"steal-3")
            .unwrap_err(),
        VtxError::Unauthorized
    );
    assert_eq!(
        eng.freeze(bob.account_id, alice.account_id, asset.asset_id, 100, b"steal-4")
            .unwrap_err(),
        VtxError::Unauthorized
    );

    // Zero amount & self transfer rejected
    assert_eq!(
        eng.transfer(
            alice.account_id,
            alice.account_id,
            bob.account_id,
            asset.asset_id,
            0,
            b"zero-1",
        )
        .unwrap_err(),
        VtxError::InvalidInput
    );
    assert_eq!(
        eng.transfer(
            alice.account_id,
            alice.account_id,
            alice.account_id,
            asset.asset_id,
            10,
            b"self-1",
        )
        .unwrap_err(),
        VtxError::InvalidInput
    );

    // Integer overflow check (uncapped asset, mint u64::MAX then +1 must fail cleanly)
    let uncapped = eng
        .register_asset(
            treasury_id,
            b"VTX_TEST_BIG",
            b"unit",
            0,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        )
        .unwrap();
    eng.mint(
        treasury_id,
        alice.account_id,
        uncapped.asset_id,
        u64::MAX - 10,
        b"big-1",
    )
    .unwrap();
    assert_eq!(
        eng.mint(treasury_id, bob.account_id, uncapped.asset_id, 11, b"big-2")
            .unwrap_err(),
        VtxError::ArithmeticOverflow
    );

    // Wrong password rejected
    assert_eq!(
        eng.authenticate(b"alice", b"Wrong-Token-999").unwrap_err(),
        VtxError::Unauthorized
    );

    eng.verify_conservation().unwrap();
    eng.verify_audit_chain().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrency_no_negative_balance_no_double_spend_and_exact_conservation() {
    let dir = temp_ledger_dir("concurrency");
    let eng = VtxEngine::open(&dir).unwrap();
    let treasury = eng
        .bootstrap_genesis(b"treasury", b"Treasury-Conc-01")
        .unwrap();
    let alice = eng
        .create_account(treasury, b"alice", AccountRole::Standard, b"Alice-Conc-01")
        .unwrap();
    let bob = eng
        .create_account(treasury, b"bob", AccountRole::Standard, b"Bob-Conc-02")
        .unwrap();
    let carol = eng
        .create_account(treasury, b"carol", AccountRole::Standard, b"Carol-Conc-03")
        .unwrap();
    let asset = eng
        .register_asset(
            treasury,
            b"VTX_TEST_CONC",
            b"q",
            100_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
        )
        .unwrap();

    // Mint exactly 1_000 units to Alice.
    // 8 threads will each try 20 transfers of 15 units (= 2_400 attempted > 1_000 available!).
    // Exact maximum that can succeed = floor(1000 / 15) = 66 transfers (990 units), leaving Alice with 10!
    eng.mint(treasury, alice.account_id, asset.asset_id, 1_000, b"conc-init")
        .unwrap();

    let threads = 8usize;
    let per_thread = 20usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for t in 0..threads {
        let e = eng.clone();
        let b = barrier.clone();
        let to_id = if t % 2 == 0 {
            bob.account_id
        } else {
            carol.account_id
        };
        handles.push(thread::spawn(move || {
            b.wait();
            let mut ok_cnt = 0u64;
            let mut insuff_cnt = 0u64;
            for i in 0..per_thread {
                let key = format!("c-t{t}-i{i}");
                match e.transfer(
                    alice.account_id,
                    alice.account_id,
                    to_id,
                    asset.asset_id,
                    15,
                    key.as_bytes(),
                ) {
                    Ok(r) if !r.replayed => ok_cnt += 1,
                    Err(VtxError::InsufficientBalance) => insuff_cnt += 1,
                    other => panic!("unexpected concurrent transfer result: {other:?}"),
                }
            }
            (ok_cnt, insuff_cnt)
        }));
    }

    let mut total_ok = 0u64;
    let mut total_insuff = 0u64;
    for h in handles {
        let (ok, ins) = h.join().unwrap();
        total_ok += ok;
        total_insuff += ins;
    }

    assert_eq!(total_ok, 66);
    assert_eq!(total_insuff, (threads * per_thread) as u64 - 66);

    let a = eng.balance(alice.account_id, asset.asset_id).unwrap();
    let b = eng.balance(bob.account_id, asset.asset_id).unwrap();
    let c = eng.balance(carol.account_id, asset.asset_id).unwrap();
    assert_eq!(a.available, 10);
    assert_eq!(a.total + b.total + c.total, 1_000);

    // Now test 8 threads racing the EXACT SAME idempotency key from Bob -> Carol (must execute ONCE!)
    let b_before = b.available;
    let c_before = c.available;
    let barrier2 = Arc::new(Barrier::new(threads));
    let mut handles2 = Vec::with_capacity(threads);
    for _ in 0..threads {
        let e = eng.clone();
        let br = barrier2.clone();
        handles2.push(thread::spawn(move || {
            br.wait();
            e.transfer(
                bob.account_id,
                bob.account_id,
                carol.account_id,
                asset.asset_id,
                50,
                b"shared-idem-race-key",
            )
            .unwrap()
        }));
    }
    let mut fresh = 0usize;
    let mut replayed = 0usize;
    let mut first_tx_id = None;
    for h in handles2 {
        let r = h.join().unwrap();
        if r.replayed {
            replayed += 1;
        } else {
            fresh += 1;
        }
        if let Some(tid) = first_tx_id {
            assert_eq!(tid, r.tx_id);
        } else {
            first_tx_id = Some(r.tx_id);
        }
    }
    assert_eq!(fresh, 1, "shared idempotency key must execute strictly once");
    assert_eq!(replayed, threads - 1);

    let b_after = eng.balance(bob.account_id, asset.asset_id).unwrap();
    let c_after = eng.balance(carol.account_id, asset.asset_id).unwrap();
    assert_eq!(b_after.available, b_before - 50);
    assert_eq!(c_after.available, c_before + 50);

    let cons = eng.verify_conservation().unwrap();
    assert!(cons.journal_reconciled);
    assert_eq!(cons.total_circulating_all_assets, 1_000);
    eng.verify_audit_chain().unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fault_recovery_restart_corrupt_snapshot_wal_replay_torn_tail_and_audit_tamper() {
    let dir = temp_ledger_dir("recovery");
    let (alice_id, bob_id, carol_id, asset_id, expected_seq) = {
        let eng = VtxEngine::open(&dir).unwrap();
        let treasury = eng
            .bootstrap_genesis(b"treasury", b"Treasury-Rec-01")
            .unwrap();
        let alice = eng
            .create_account(treasury, b"alice", AccountRole::Standard, b"Alice-Rec-01")
            .unwrap();
        let bob = eng
            .create_account(treasury, b"bob", AccountRole::Standard, b"Bob-Rec-02")
            .unwrap();
        let carol = eng
            .create_account(treasury, b"carol", AccountRole::Standard, b"Carol-Rec-03")
            .unwrap();
        let asset = eng
            .register_asset(
                treasury,
                b"VTX_TEST_REC",
                b"q",
                50_000,
                VTX_ASSET_FLAG_ISOLATED_TEST,
            )
            .unwrap();
        eng.mint(treasury, alice.account_id, asset.asset_id, 5_000, b"rec-m1")
            .unwrap();
        eng.transfer(
            alice.account_id,
            alice.account_id,
            bob.account_id,
            asset.asset_id,
            1_200,
            b"rec-t1",
        )
        .unwrap();
        eng.freeze(bob.account_id, bob.account_id, asset.asset_id, 300, b"rec-f1")
            .unwrap();
        eng.transfer(
            alice.account_id,
            alice.account_id,
            carol.account_id,
            asset.asset_id,
            800,
            b"rec-t2",
        )
        .unwrap();
        eng.consume(
            carol.account_id,
            carol.account_id,
            asset.asset_id,
            250,
            b"rec-c1",
        )
        .unwrap();
        (
            alice.account_id,
            bob.account_id,
            carol.account_id,
            asset.asset_id,
            eng.status().audit_seq,
        )
    };

    // 1) Clean restart recovery
    {
        let eng = VtxEngine::open(&dir).unwrap();
        assert!(eng.recovery_info().recovered_from_snapshot);
        assert_eq!(eng.status().audit_seq, expected_seq);
        assert_eq!(eng.balance(alice_id, asset_id).unwrap().available, 3_000);
        assert_eq!(eng.balance(bob_id, asset_id).unwrap().available, 900);
        assert_eq!(eng.balance(bob_id, asset_id).unwrap().frozen, 300);
        assert_eq!(eng.balance(carol_id, asset_id).unwrap().available, 550);
        // Replaying old idempotency key after restart must NOT double-spend!
        let dup = eng
            .transfer(alice_id, alice_id, bob_id, asset_id, 1_200, b"rec-t1")
            .unwrap();
        assert!(dup.replayed);
        assert_eq!(eng.balance(alice_id, asset_id).unwrap().available, 3_000);
        eng.verify_conservation().unwrap();
        eng.verify_audit_chain().unwrap();
    }

    // 2) Corrupt the newest snapshot slot -> automatic fallback to backup slot + WAL catch-up!
    {
        let latest_slot = {
            let e = VtxEngine::open(&dir).unwrap();
            e.recovery_info().snapshot_slot
        };
        let corrupt_path = dir.join(latest_slot);
        fs::write(&corrupt_path, b"CORRUPTED_PRIMARY_SNAPSHOT_GARBAGE").unwrap();

        let eng = VtxEngine::open(&dir).unwrap();
        assert!(eng.recovery_info().recovered_from_snapshot);
        assert_ne!(eng.recovery_info().snapshot_slot, latest_slot);
        // WAL replayed the final frame missed by the older backup snapshot!
        assert_eq!(eng.status().audit_seq, expected_seq);
        assert_eq!(eng.balance(alice_id, asset_id).unwrap().available, 3_000);
        assert_eq!(eng.balance(bob_id, asset_id).unwrap().frozen, 300);
        assert_eq!(eng.balance(carol_id, asset_id).unwrap().available, 550);
        eng.verify_conservation().unwrap();
        eng.verify_audit_chain().unwrap();
    }

    // 3) Delete BOTH snapshots and inject a simulated crash torn tail into journal.wal!
    {
        let _ = fs::remove_file(dir.join("snap_a.bin"));
        let _ = fs::remove_file(dir.join("snap_b.bin"));
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.join("journal.wal"))
            .unwrap();
        f.write_all(b"VTXW\x01\x00\x05\x00PARTIAL_CRASH_FRAME").unwrap();
        f.sync_all().unwrap();

        let eng = VtxEngine::open(&dir).unwrap();
        let rec = eng.recovery_info();
        assert!(!rec.recovered_from_snapshot);
        assert!(rec.wal_stats.frames_applied >= 9);
        assert!(rec.wal_stats.torn_tail_bytes > 0);
        assert_eq!(eng.balance(alice_id, asset_id).unwrap().available, 3_000);
        assert_eq!(eng.balance(bob_id, asset_id).unwrap().available, 900);
        assert_eq!(eng.balance(bob_id, asset_id).unwrap().frozen, 300);
        assert_eq!(eng.balance(carol_id, asset_id).unwrap().available, 550);
        // Auth must still work after WAL-only recovery (verifiers persisted, never raw tokens!)
        eng.authenticate(b"alice", b"Alice-Rec-01").unwrap();
        let wal_raw = fs::read(dir.join("journal.wal")).unwrap();
        assert!(
            !wal_raw
                .windows(b"Alice-Rec-01".len())
                .any(|w| w == b"Alice-Rec-01"),
            "raw auth tokens must NEVER appear in journal.wal"
        );
        eng.verify_conservation().unwrap();
        eng.verify_audit_chain().unwrap();
    }

    // 4) Tampered audit record MUST be detected immediately by verify_audit_chain()
    {
        let mut ledger = Box::new(VtxLedger::new_const());
        let tid = ledger
            .bootstrap_genesis(b"treasury", b"Treasury-Tamper-01", 1)
            .unwrap();
        let a = ledger
            .create_account(tid, b"alice", AccountRole::Standard, b"Alice-Tamper-01", 2)
            .unwrap();
        let asset = ledger
            .register_asset(
                tid,
                b"VTX_TEST_TMP",
                b"q",
                1_000,
                VTX_ASSET_FLAG_ISOLATED_TEST,
                3,
            )
            .unwrap();
        ledger
            .mint(tid, a.account_id, asset.asset_id, 500, b"tmp-m1", 4)
            .unwrap();
        ledger.verify_audit_chain().unwrap();

        // Flip 1 bit in audit record #3 amount
        ledger.audit[2].amount ^= 1;
        assert!(matches!(
            ledger.verify_audit_chain(),
            Err(VtxError::AuditChainBroken(3))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_audit_zero_floating_point_in_core_settlement_sources() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/lib.rs", "src/ledger.rs", "src/codec.rs", "src/store.rs"] {
        let text = fs::read_to_string(manifest_dir.join(rel)).unwrap();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !trimmed.contains("f32") && !trimmed.contains("f64"),
                "floating-point type found in {rel}:{}: {trimmed}",
                idx + 1
            );
        }
    }
}
