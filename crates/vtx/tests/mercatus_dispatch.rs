//! Opcode 20..=31 dispatch. Opcodes 17..=19 are rejected here on purpose.
use veltrix_abi::{
    MercatusIpcReq, MERCATUS_FLAG_INDEPENDENT, MERCATUS_FLAG_LIVE, VTX_AGENT_STATE_ACTIVE,
    VTX_AGENT_STATE_COMPLETED, VTX_AGENT_STATE_REGISTERED, VTX_ASSET_FLAG_ISOLATED_TEST,
    VTX_ERR_EXISTS, VTX_ERR_INVALID, VTX_ERR_MARKET_DISABLED, VTX_ERR_PASSPORT_REVOKED,
    VTX_ERR_PRIV_ESCALATION, VTX_ERR_PROMPT_ONLY_BOT, VTX_ERR_UNAUTH, VTX_FUNDING_USER,
    VTX_HIRE_SINGLE_TASK, VTX_OP_BOT_HIRE, VTX_OP_BOT_QUERY, VTX_OP_BOT_REGISTER, VTX_OP_BUDGET_ALLOC,
    VTX_OP_BUDGET_METER, VTX_OP_BUDGET_SET, VTX_OP_CONTRACT_SETTLE, VTX_OP_CONTRACT_TRANSITION,
    VTX_OP_MARKET_SUMMARY, VTX_OP_PASSPORT_ISSUE, VTX_OP_PASSPORT_REVOKE, VTX_OP_PASSPORT_VERIFY,
    VTX_OP_PLUGIN_BIND, VTX_ROLE_AUDITOR, VTX_ROLE_ISSUER_ADMIN, VTX_ROLE_STANDARD,
};
use veltrix_vtx::{dispatch_mercatus, AccountRole, MercatusEngine, VtxLedger, BOT_CAP_REASONING};

fn put(dst: &mut [u8], src: &[u8]) -> u8 {
    dst[..src.len()].copy_from_slice(src);
    src.len() as u8
}

fn setup() -> (VtxLedger, MercatusEngine) {
    let mut ledger = VtxLedger::new_const();
    let mut merc = MercatusEngine::new([0x4D; 32]);
    merc.seed_default_rate_cards().unwrap();
    ledger
        .bootstrap_genesis(b"issuer", b"Issuer-Root-Secret-01", 1)
        .unwrap();
    ledger
        .create_account(1, b"alice", AccountRole::Standard, b"Alice-User-Secret-01", 2)
        .unwrap();
    ledger
        .register_asset(1, b"VTX_TEST_TOKEN", b"micro-tok", 10_000_000, VTX_ASSET_FLAG_ISOLATED_TEST, 10)
        .unwrap();
    ledger.mint(1, 2, 1, 50_000, b"m-alice", 11).unwrap();
    (ledger, merc)
}

fn bot(op: u32) -> MercatusIpcReq {
    let mut req = MercatusIpcReq::empty();
    req.op = op;
    req.flags = MERCATUS_FLAG_INDEPENDENT;
    req.exec_env = 2;
    req.agent_len = put(&mut req.agent, b"bot_linux");
    req.vendor_len = put(&mut req.vendor, b"vendor_a");
    req.version_len = put(&mut req.version, b"1.0.0");
    req.model_len = put(&mut req.model, b"gpt-oss-20b");
    req.tool_len = put(&mut req.tool, b"native_tool");
    req.plugin_len = put(&mut req.plugin, b"vlens_plugin");
    req.meeting_len = put(&mut req.meeting, b"meet-1");
    req.idem_len = put(&mut req.idem, b"hire-1");
    req.signature = [0x22; 32];
    req.vendor_account = 3;
    req.capability_bits = BOT_CAP_REASONING;
    req.base_hire = 1;
    req.req_mem_mb = 16;
    req.data_scope = 1;
    req
}

#[test]
fn opcodes_20_through_31_round_trip_and_17_stays_out() {
    let (mut ledger, mut merc) = setup();
    let foreign = bot(VTX_OP_BUDGET_SET as u32);
    let denied = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &foreign, 100);
    assert_eq!(denied.status, VTX_ERR_INVALID);

    let mut live = bot(VTX_OP_BOT_REGISTER as u32);
    live.flags |= MERCATUS_FLAG_LIVE;
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 1, VTX_ROLE_ISSUER_ADMIN, &live, 100).status,
        VTX_ERR_MARKET_DISABLED
    );
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 0, VTX_ROLE_ISSUER_ADMIN, &bot(VTX_OP_BOT_REGISTER as u32), 100).status,
        VTX_ERR_UNAUTH
    );

    let mut prompt = bot(VTX_OP_BOT_REGISTER as u32);
    prompt.exec_env = 0;
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 1, VTX_ROLE_ISSUER_ADMIN, &prompt, 100).status,
        VTX_ERR_PROMPT_ONLY_BOT
    );
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 1, VTX_ROLE_AUDITOR, &bot(VTX_OP_BOT_REGISTER as u32), 100).status,
        VTX_ERR_PRIV_ESCALATION
    );

    let reg = dispatch_mercatus(&mut merc, &mut ledger, 1, VTX_ROLE_ISSUER_ADMIN, &bot(VTX_OP_BOT_REGISTER as u32), 100);
    assert_eq!(reg.status, 0);
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 1, VTX_ROLE_ISSUER_ADMIN, &bot(VTX_OP_BOT_REGISTER as u32), 100).status,
        VTX_ERR_EXISTS
    );
    let q = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &bot(VTX_OP_BOT_QUERY as u32), 100);
    assert_eq!(q.status, 0);
    assert_eq!(&q.code[..q.code_len as usize], b"bot_linux");

    let mut hire = bot(VTX_OP_BOT_HIRE as u32);
    hire.hire_mode = VTX_HIRE_SINGLE_TASK;
    hire.funding_mode = VTX_FUNDING_USER;
    hire.license = 1;
    hire.asset_id = 1;
    hire.amount = 100;
    hire.per_task_cap = 50;
    hire.max_concurrency = 1;
    hire.ttl_ms = 60_000;
    hire.idem_len = put(&mut hire.idem, b"hire-1");
    let hired = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &hire, 1_000);
    assert_eq!(hired.status, 0, "hire");
    let contract = hired.tx_id;
    let budget = hired.account_id;

    let mut bad = MercatusIpcReq::empty();
    bad.op = VTX_OP_CONTRACT_TRANSITION as u32;
    bad.aux = contract;
    bad.hire_mode = VTX_AGENT_STATE_REGISTERED;
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &bad, 1_000).status,
        VTX_ERR_INVALID
    );

    let mut pass = bot(VTX_OP_PASSPORT_ISSUE as u32);
    pass.aux = contract;
    pass.ttl_ms = 60_000;
    pass.permissions = 1;
    pass.vendor_len = put(&mut pass.vendor, b"alice");
    let issued = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &pass, 1_000);
    assert_eq!(issued.status, 0, "passport");
    let mut check = bot(VTX_OP_PASSPORT_VERIFY as u32);
    check.aux = issued.tx_id;
    assert_eq!(dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_AUDITOR, &check, 1_000).status, 0);
    let mut drop_pass = MercatusIpcReq::empty();
    drop_pass.op = VTX_OP_PASSPORT_REVOKE as u32;
    drop_pass.aux = issued.tx_id;
    assert_eq!(dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &drop_pass, 1_000).status, 0);
    assert_eq!(
        dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_AUDITOR, &check, 1_000).status,
        VTX_ERR_PASSPORT_REVOKED
    );

    let mut step = MercatusIpcReq::empty();
    step.op = VTX_OP_CONTRACT_TRANSITION as u32;
    step.aux = contract;
    step.hire_mode = VTX_AGENT_STATE_ACTIVE;
    assert_eq!(dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &step, 1_100).status, 0);

    let mut met = bot(VTX_OP_BUDGET_METER as u32);
    met.aux = contract;
    met.amount = 1000;
    met.vendor_len = put(&mut met.vendor, b"local-ollama");
    met.model_len = put(&mut met.model, b"gpt-oss-20b");
    met.idem_len = put(&mut met.idem, b"meter-1");
    let metered = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &met, 1_200);
    assert_eq!(metered.status, 0, "meter");
    assert!(metered.amount > 0);

    let mut extra = MercatusIpcReq::empty();
    extra.op = VTX_OP_BUDGET_ALLOC as u32;
    extra.aux = budget;
    extra.amount = 10;
    extra.idem_len = put(&mut extra.idem, b"top-1");
    let topped = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &extra, 1_300);
    assert_eq!(topped.status, 0, "budget");
    assert_eq!(topped.total, 110);

    let mut plug = bot(VTX_OP_PLUGIN_BIND as u32);
    plug.aux = contract;
    plug.tool_mask = 1;
    let bound = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &plug, 1_400);
    assert_eq!(bound.status, 0, "plugin");

    let mut done = MercatusIpcReq::empty();
    done.op = VTX_OP_CONTRACT_SETTLE as u32;
    done.aux = contract;
    done.hire_mode = VTX_AGENT_STATE_COMPLETED;
    done.idem_len = put(&mut done.idem, b"settle-1");
    let settled = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_STANDARD, &done, 1_500);
    assert_eq!(settled.status, 0, "settle");
    assert!(settled.amount > 0, "unused budget is refunded");

    let mut sum = MercatusIpcReq::empty();
    sum.op = VTX_OP_MARKET_SUMMARY as u32;
    let summary = dispatch_mercatus(&mut merc, &mut ledger, 2, VTX_ROLE_AUDITOR, &sum, 1_600);
    assert_eq!(summary.status, 0);
    assert_eq!(summary.replayed, 0);
    assert_eq!(summary.available, 1);
}
