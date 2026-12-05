//! VTX Mercatus Comprehensive Rust Verification Suite (Phases M1 & M2 + Security Red Lines).

use veltrix_abi::vmail_crypto::Sha256;
use veltrix_abi::VTX_ASSET_FLAG_ISOLATED_TEST;
use veltrix_vtx::{
    AccountRole, AgentLifecycleState, BotExecEnv, FundingMode, HireMode, LicenseGrantKind,
    MercatusEngine, UsageMetrics, UsageSource, VtxError, VtxLedger, BOT_CAP_AUDIT_VERIFY,
    BOT_CAP_CODE_EXEC, BOT_CAP_LOCAL_MODEL, BOT_CAP_MEETING_PARTICIPANT, BOT_CAP_PLUGIN_BIND,
    BOT_CAP_REASONING, BOT_CAP_TOOL_USE, PPERM_BUDGET_DEBIT, PPERM_FORBIDDEN_AURUM_PRIVATE,
    PPERM_FORBIDDEN_HIRE_OTHER_BOT, PPERM_MEETING_JOIN, PPERM_MEETING_SPEAK, PPERM_PLUGIN_TOOLS,
    PPERM_TASK_EXECUTE, VTX_LIVE_MARKET_ENABLED,
};

fn sig(tag: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.finalize()
}

fn setup() -> (VtxLedger, MercatusEngine) {
    let mut ledger = VtxLedger::new_const();
    let mut merc = MercatusEngine::new([0x7Au8; 32]);
    merc.seed_default_rate_cards().unwrap();

    ledger
        .bootstrap_genesis(b"issuer", b"Issuer-Root-Secret-01", 1)
        .unwrap();
    ledger
        .create_account(1, b"alice", AccountRole::Standard, b"Alice-User-Secret-01", 2)
        .unwrap();
    ledger
        .create_account(1, b"vendor_a", AccountRole::Standard, b"Vendor-Alpha-Secret-01", 3)
        .unwrap();
    ledger
        .create_account(1, b"vendor_b", AccountRole::Standard, b"Vendor-Beta-Secret-01", 4)
        .unwrap();
    ledger
        .register_asset(
            1,
            b"VTX_TEST_TOKEN",
            b"micro-tok",
            10_000_000,
            VTX_ASSET_FLAG_ISOLATED_TEST,
            10,
        )
        .unwrap();
    ledger.mint(1, 2, 1, 50_000, b"m-alice", 11).unwrap();
    ledger.mint(1, 3, 1, 20_000, b"m-va", 12).unwrap();
    ledger.mint(1, 4, 1, 20_000, b"m-vb", 13).unwrap();
    (ledger, merc)
}

#[test]
fn m1_rejects_prompt_only_fake_bot_and_enforces_live_market_off() {
    let (_ledger, mut merc) = setup();
    assert!(!VTX_LIVE_MARKET_ENABLED);
    assert_eq!(merc.summary(100).market_count, 4);

    // Pure prompt-only template MUST be rejected
    let err = merc
        .register_bot(
            b"fake_prompt_bot",
            b"vendor_a",
            3,
            b"0.1",
            BOT_CAP_REASONING,
            b"gpt-oss-20b",
            BotExecEnv::PromptOnly,
            b"none",
            b"none",
            0x01,
            10,
            16,
            1,
            true,
            sig(b"fake"),
        )
        .unwrap_err();
    assert_eq!(err, VtxError::PromptOnlyBot);

    // Non-independent session bot MUST also be rejected
    let err2 = merc
        .register_bot(
            b"fake_shared_bot",
            b"vendor_a",
            3,
            b"0.1",
            BOT_CAP_REASONING,
            b"gpt-oss-20b",
            BotExecEnv::LocalSubprocessSandbox,
            b"calc",
            b"code_lens",
            0x01,
            10,
            16,
            1,
            false,
            sig(b"fake2"),
        )
        .unwrap_err();
    assert_eq!(err2, VtxError::PromptOnlyBot);
}

#[test]
fn m1_m2_three_funding_modes_passport_budget_exhaustion_revocation_and_refund() {
    let (mut ledger, mut merc) = setup();
    let caps = BOT_CAP_REASONING
        | BOT_CAP_CODE_EXEC
        | BOT_CAP_TOOL_USE
        | BOT_CAP_AUDIT_VERIFY
        | BOT_CAP_MEETING_PARTICIPANT
        | BOT_CAP_PLUGIN_BIND
        | BOT_CAP_LOCAL_MODEL;

    // Register 3 distinct independent Bots
    merc.register_bot(
        b"bot_arch_self",
        b"vendor_a",
        3,
        b"1.0.0",
        caps,
        b"gpt-oss-20b",
        BotExecEnv::LocalSubprocessSandbox,
        b"repo_scan",
        b"code_lens",
        0x03,
        100,
        128,
        10,
        true,
        sig(b"bot1"),
    )
    .unwrap();
    merc.register_bot(
        b"bot_sec_user",
        b"vendor_b",
        4,
        b"1.0.0",
        caps,
        b"gpt-oss-20b",
        BotExecEnv::LocalSubprocessSandbox,
        b"audit_verify",
        b"sec_lens",
        0x03,
        100,
        128,
        10,
        true,
        sig(b"bot2"),
    )
    .unwrap();
    merc.register_bot(
        b"bot_ops_budget",
        b"vendor_b",
        4,
        b"1.0.0",
        caps,
        b"reasoning-pro-v1",
        BotExecEnv::VosNativeEl0,
        b"ops_plan",
        b"ops_lens",
        0x03,
        100,
        128,
        10,
        true,
        sig(b"bot3"),
    )
    .unwrap();

    // Anti-escalation: a Bot MUST NOT hire another Bot
    assert_eq!(
        merc.hire_bot(
            &mut ledger,
            2,
            true,
            b"bot_arch_self",
            b"mtg-01",
            1,
            HireMode::SingleMeeting,
            LicenseGrantKind::ServiceEntitlement,
            FundingMode::Budgeted,
            FundingMode::Budgeted,
            FundingMode::Budgeted,
            500,
            500,
            500,
            1,
            60_000,
            100,
            600_000,
            b"deny-hire"
        )
        .unwrap_err(),
        VtxError::PrivilegeEscalation
    );

    // 1. Self-Funded (vendor_a account 3 funds it)
    let (c1, _b1) = merc
        .hire_bot(
            &mut ledger,
            2,
            false,
            b"bot_arch_self",
            b"mtg-01",
            1,
            HireMode::SingleMeeting,
            LicenseGrantKind::ServiceEntitlement,
            FundingMode::SelfFunded,
            FundingMode::SelfFunded,
            FundingMode::SelfFunded,
            1_000,
            500,
            1_000,
            2,
            60_000,
            100,
            600_000,
            b"hire-1",
        )
        .unwrap();
    // 2. User-Funded (alice account 2 funds it)
    let (c2, _b2) = merc
        .hire_bot(
            &mut ledger,
            2,
            false,
            b"bot_sec_user",
            b"mtg-01",
            1,
            HireMode::SingleTask,
            LicenseGrantKind::SoftwareLicense,
            FundingMode::UserFunded,
            FundingMode::UserFunded,
            FundingMode::UserFunded,
            1_000,
            500,
            1_000,
            2,
            60_000,
            101,
            600_000,
            b"hire-2",
        )
        .unwrap();
    // 3. Budgeted (tight cap of 60 units to test exhaustion safe stop!)
    let (c3, b3) = merc
        .hire_bot(
            &mut ledger,
            2,
            false,
            b"bot_ops_budget",
            b"mtg-01",
            1,
            HireMode::AppPluginDedicated,
            LicenseGrantKind::DeploymentRight,
            FundingMode::Budgeted,
            FundingMode::Budgeted,
            FundingMode::Budgeted,
            60,
            60,
            60,
            1,
            60_000,
            102,
            600_000,
            b"hire-3",
        )
        .unwrap();

    // Verify license clarifications (never grants 3rd-party account/keys/unlimited)
    let hc2 = merc.find_contract(c2).unwrap();
    assert!(!hc2.grants_third_party_account);
    assert!(!hc2.grants_private_api_keys);
    assert!(!hc2.grants_unlimited_inference);

    // Issue 3 independent V-Agent Passports; forbidden permissions rejected
    assert_eq!(
        merc.issue_contract_passport(
            c1,
            b"alice",
            PPERM_MEETING_JOIN | PPERM_FORBIDDEN_AURUM_PRIVATE,
            0x01,
            sig(b"pk1"),
            110,
            60_000,
        )
        .unwrap_err(),
        VtxError::PrivilegeEscalation
    );
    assert_eq!(
        merc.issue_contract_passport(
            c1,
            b"alice",
            PPERM_MEETING_JOIN | PPERM_FORBIDDEN_HIRE_OTHER_BOT,
            0x01,
            sig(b"pk1"),
            110,
            60_000,
        )
        .unwrap_err(),
        VtxError::PrivilegeEscalation
    );
    // Plaintext API key marker in hirer label MUST be rejected
    assert_eq!(
        merc.issue_contract_passport(
            c1,
            b"sk-secret1234",
            PPERM_MEETING_JOIN,
            0x01,
            sig(b"pk1"),
            110,
            60_000,
        )
        .unwrap_err(),
        VtxError::InvalidInput
    );

    let perms = PPERM_MEETING_JOIN
        | PPERM_MEETING_SPEAK
        | PPERM_TASK_EXECUTE
        | PPERM_PLUGIN_TOOLS
        | PPERM_BUDGET_DEBIT;
    let p1 = merc
        .issue_contract_passport(c1, b"alice", perms, 0x01, sig(b"pk1"), 120, 60_000)
        .unwrap();
    let p2 = merc
        .issue_contract_passport(c2, b"alice", perms, 0x02, sig(b"pk2"), 121, 60_000)
        .unwrap();
    let p3 = merc
        .issue_contract_passport(c3, b"alice", perms, 0x04, sig(b"pk3"), 122, 60_000)
        .unwrap();

    // Activate all 3 contracts (AUTHORIZED -> ACTIVE)
    assert_eq!(
        merc.transition_contract(c1, AgentLifecycleState::Active).unwrap(),
        AgentLifecycleState::Active
    );
    assert_eq!(
        merc.transition_contract(c2, AgentLifecycleState::Active).unwrap(),
        AgentLifecycleState::Active
    );
    assert_eq!(
        merc.transition_contract(c3, AgentLifecycleState::Active).unwrap(),
        AgentLifecycleState::Active
    );

    // Verify passports valid for mtg-01, invalid for wrong meeting
    merc.passports
        .verify_passport(&p1, 130, Some(b"mtg-01"), PPERM_MEETING_JOIN, true)
        .unwrap();
    // Replay nonce rejected when one-time nonce enforced
    assert_eq!(
        merc.passports
            .verify_passport(&p1, 131, Some(b"mtg-01"), PPERM_MEETING_JOIN, true)
            .unwrap_err(),
        VtxError::PassportInvalid
    );
    // Wrong meeting rejected
    assert_eq!(
        merc.passports
            .verify_passport(&p2, 132, Some(b"mtg-other"), PPERM_MEETING_JOIN, false)
            .unwrap_err(),
        VtxError::Unauthorized
    );

    // Plugin binding: wildcard u32::MAX rejected; least-privilege accepted
    assert_eq!(
        merc.bind_plugin_bot(b"code_lens", c1, u32::MAX, b"alice", b"vos", b"mtg-01", false)
            .unwrap_err(),
        VtxError::PrivilegeEscalation
    );
    let bind1 = merc
        .bind_plugin_bot(b"code_lens", c1, 0b0011, b"alice", b"vos", b"mtg-01", false)
        .unwrap();
    assert!(bind1 > 0);

    // Meter real usage across all 3 funding sources with distinct model rate cards!
    let u_local = UsageMetrics {
        source: UsageSource::LocalOllamaActual,
        input_tokens: 1_500,
        output_tokens: 800,
        cached_tokens: 200,
        reasoning_tokens: 300,
        cpu_ms: 250,
        gpu_ms: 100,
        memory_mb_s: 120,
        storage_kb: 4,
        network_kb: 2,
        tool_calls: 2,
        exec_ms: 250,
    };
    let cost1 = merc
        .meter_and_debit(
            &mut ledger,
            c1,
            b"local-ollama",
            b"gpt-oss-20b",
            &u_local,
            0,
            b"m1",
            200,
        )
        .unwrap();
    // Idempotent retry returns exact same cost without double-debiting!
    let cost1_retry = merc
        .meter_and_debit(
            &mut ledger,
            c1,
            b"local-ollama",
            b"gpt-oss-20b",
            &u_local,
            0,
            b"m1",
            201,
        )
        .unwrap();
    assert_eq!(cost1, cost1_retry);

    let cost2 = merc
        .meter_and_debit(
            &mut ledger,
            c2,
            b"local-ollama",
            b"gpt-oss-20b",
            &u_local,
            0,
            b"m2",
            202,
        )
        .unwrap();
    assert_eq!(cost1, cost2);

    // Vendor A reasoning-pro-v1 has strictly higher model-level conversion rates than local-ollama
    let u_vendor = UsageMetrics {
        source: UsageSource::AuthorizedProviderActual,
        input_tokens: 1_000,
        output_tokens: 1_000,
        cached_tokens: 0,
        reasoning_tokens: 0,
        cpu_ms: 100,
        gpu_ms: 0,
        memory_mb_s: 0,
        storage_kb: 0,
        network_kb: 0,
        tool_calls: 1,
        exec_ms: 100,
    };
    let cost3 = merc
        .meter_and_debit(
            &mut ledger,
            c3,
            b"auth-vendor-a",
            b"reasoning-pro-v1",
            &u_vendor,
            0,
            b"m3a",
            203,
        )
        .unwrap();
    assert!(cost3 > cost1, "different models must have distinct conversion rates");
    assert_eq!(cost3, 55); // 12 + 36 + 2 + 5 = 55 <= 60 cap

    // Next request on c3 exceeds remaining 5 units -> BudgetExhausted + safe stop + checkpoint!
    let exh_err = merc
        .meter_and_debit(
            &mut ledger,
            c3,
            b"auth-vendor-a",
            b"reasoning-pro-v1",
            &u_vendor,
            0,
            b"m3b",
            204,
        )
        .unwrap_err();
    assert_eq!(exh_err, VtxError::BudgetExhausted);
    let bg3 = merc.find_budget(b3).unwrap();
    assert!(bg3.exhausted);
    assert!(bg3.task_state_checkpointed);

    // Bot MUST NOT auto-top-up its own budget
    assert_eq!(
        merc.approve_budget_topup(&mut ledger, 2, true, b3, 100, b"bot-topup", 205)
            .unwrap_err(),
        VtxError::PrivilegeEscalation
    );

    // Revoke p2 mid-meeting -> immediate denial while Bot's long-term base identity stays registered!
    merc.passports.revoke_passport(p2.passport_id).unwrap();
    assert_eq!(
        merc.passports
            .verify_passport(&p2, 210, Some(b"mtg-01"), PPERM_MEETING_JOIN, false)
            .unwrap_err(),
        VtxError::PassportRevoked
    );
    assert!(merc.find_bot(b"bot_sec_user").is_some());

    // Settle all 3 contracts and verify exact unused refund + ledger conservation!
    let r1 = merc
        .settle_and_close_contract(&mut ledger, c1, AgentLifecycleState::Completed, b"s1", 300)
        .unwrap();
    let r2 = merc
        .settle_and_close_contract(&mut ledger, c2, AgentLifecycleState::Terminated, b"s2", 301)
        .unwrap();
    let r3 = merc
        .settle_and_close_contract(&mut ledger, c3, AgentLifecycleState::Completed, b"s3", 302)
        .unwrap();
    assert_eq!(r1, 1_000 - cost1);
    assert_eq!(r2, 1_000 - cost2);
    assert_eq!(r3, 60 - cost3);

    // After meeting end, p3 is revoked too
    assert_eq!(
        merc.passports
            .verify_passport(&p3, 305, Some(b"mtg-01"), PPERM_MEETING_JOIN, false)
            .unwrap_err(),
        VtxError::PassportRevoked
    );

    // Separate funding source totals verified (never commingled!)
    let sum = merc.summary(310);
    assert_eq!(sum.total_self_funded_spent, cost1);
    assert_eq!(sum.total_user_funded_spent, cost2);
    assert_eq!(sum.total_budgeted_spent, cost3);
    assert!(ledger.verify_conservation().is_ok());
    assert!(ledger.verify_audit_chain().is_ok());
    assert_eq!(ledger.balance(2, 1).unwrap().frozen, 0);
    assert_eq!(ledger.balance(3, 1).unwrap().frozen, 0);
}

#[test]
fn m1_m2_static_zero_float_audit_on_mercatus_and_passport() {
    for rel in ["src/mercatus.rs", "src/passport.rs"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let src = std::fs::read_to_string(&path).expect("read source");
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for bad in ["f32", "f64"] {
                assert!(
                    !trimmed.contains(bad),
                    "forbidden float token `{}` in {}:{}",
                    bad,
                    rel,
                    idx + 1
                );
            }
        }
    }
}
