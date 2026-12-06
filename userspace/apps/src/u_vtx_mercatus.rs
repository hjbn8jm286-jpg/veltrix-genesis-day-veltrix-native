#![no_std]
#![no_main]

//! Runs the Mercatus engine inside the guest. Ops 17..=19 stay the meter.
//! Bot registration uses opcodes 20..=31's engine. live_market stays off.

use core::mem::MaybeUninit;
use libveltrix::*;
use veltrix_vtx::{BotExecEnv, MercatusEngine, VtxError, BOT_CAP_REASONING, PPERM_TASK_EXECUTE, VTX_LIVE_MARKET_ENABLED};

static mut MERC: MaybeUninit<MercatusEngine> = MaybeUninit::uninit();

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    if VTX_LIVE_MARKET_ENABLED {
        print("[mercatus] LIVE_MARKET\n");
        exit(1);
    }
    let merc = unsafe {
        MERC.write(MercatusEngine::new([0x7A; 32]));
        MERC.assume_init_mut()
    };
    if merc.seed_default_rate_cards().is_err() {
        print("[mercatus] RATE_FAIL\n");
        exit(2);
    }
    let denied = merc.register_bot(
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
        [0x11; 32],
    );
    if denied != Err(VtxError::PromptOnlyBot) {
        print("[mercatus] PROMPT_NOT_DENIED\n");
        exit(3);
    }
    if merc
        .register_bot(
            b"bot_linux",
            b"vendor_a",
            3,
            b"1.0.0",
            BOT_CAP_REASONING,
            b"gpt-oss-20b",
            BotExecEnv::LocalSubprocessSandbox,
            b"native_tool",
            b"vlens_plugin",
            0x01,
            10,
            16,
            1,
            true,
            [0x22; 32],
        )
        .is_err()
    {
        print("[mercatus] REGISTER_FAIL\n");
        exit(4);
    }
    print("[mercatus] live_market=0 prompt_only=denied bot=registered\n");
    service_dispatch();
    drop_caps_and_check();
    print("[mercatus] dispatch=ok live_market=0\n");
    exit(0);
}

fn put(dst: &mut [u8], src: &[u8]) -> u8 {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n as u8
}

fn fail_svc(msg: &str, code: i64) -> ! {
    print("[mercatus] FAIL ");
    print(msg);
    print(" ");
    print_i64(code);
    print("\n");
    exit(10);
}

fn need(ep: u32, req: &MercatusIpcReq, msg: &str) -> VtxIpcResp {
    match vtx_mercatus(ep, req) {
        Ok(resp) => resp,
        Err(code) => fail_svc(msg, code),
    }
}

fn need_err(ep: u32, req: &MercatusIpcReq, expect: i64, msg: &str) {
    match vtx_mercatus(ep, req) {
        Err(code) if code == expect => {}
        Err(code) => fail_svc(msg, code),
        Ok(_) => fail_svc(msg, 0),
    }
}

fn bot_req(op: u32) -> MercatusIpcReq {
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
    req.signature = [0x22; 32];
    req.vendor_account = 1;
    req.capability_bits = BOT_CAP_REASONING;
    req.base_hire = 1;
    req.req_mem_mb = 16;
    req.data_scope = 1;
    req
}

fn service_dispatch() {
    let Some(ep) = wait_for_service(VTX_SERVICE_NAME, 3000) else {
        fail_svc("no vtx service", -1);
    };
    if vtx_auth(ep, b"treasury", b"Vtx-Test-Root-001").is_err() {
        fail_svc("auth", -1);
    }
    let asset_id = match vtx_register_asset(ep, b"VTX_TEST_TOK", b"tok", 1_000_000, VTX_ASSET_FLAG_ISOLATED_TEST) {
        Ok(resp) => resp.asset_id,
        Err(VTX_ERR_EXISTS) => 1,
        Err(code) => fail_svc("asset", code),
    };
    if vtx_mint(ep, b"treasury", b"VTX_TEST_TOK", 1_000, b"mint-puritas").is_err() {
        fail_svc("mint", -1);
    }
    let mut prompt = bot_req(VTX_OP_BOT_REGISTER as u32);
    prompt.exec_env = 0;
    prompt.agent_len = put(&mut prompt.agent, b"fake_prompt_bot");
    need_err(ep, &prompt, VTX_ERR_PROMPT_ONLY_BOT, "prompt");
    need(ep, &bot_req(VTX_OP_BOT_REGISTER as u32), "register");
    let queried = need(ep, &bot_req(VTX_OP_BOT_QUERY as u32), "query");
    if &queried.code[..queried.code_len as usize] != b"bot_linux" {
        fail_svc("query name", -1);
    }
    let mut hire = bot_req(VTX_OP_BOT_HIRE as u32);
    hire.hire_mode = VTX_HIRE_SINGLE_TASK;
    hire.funding_mode = VTX_FUNDING_USER;
    hire.license = 1;
    hire.asset_id = asset_id;
    hire.amount = 100;
    hire.per_task_cap = 50;
    hire.max_concurrency = 1;
    hire.ttl_ms = 60_000;
    hire.idem_len = put(&mut hire.idem, b"hire-1");
    let hired = need(ep, &hire, "hire");
    let mut bad = MercatusIpcReq::empty();
    bad.op = VTX_OP_CONTRACT_TRANSITION as u32;
    bad.aux = hired.tx_id;
    bad.hire_mode = VTX_AGENT_STATE_REGISTERED;
    need_err(ep, &bad, VTX_ERR_INVALID, "bad transition");
    let mut pass = bot_req(VTX_OP_PASSPORT_ISSUE as u32);
    pass.aux = hired.tx_id;
    pass.ttl_ms = 60_000;
    pass.permissions = PPERM_TASK_EXECUTE;
    pass.vendor_len = put(&mut pass.vendor, b"treasury");
    let issued = need(ep, &pass, "passport");
    let mut check = bot_req(VTX_OP_PASSPORT_VERIFY as u32);
    check.aux = issued.tx_id;
    need(ep, &check, "verify");
    let mut drop_pass = MercatusIpcReq::empty();
    drop_pass.op = VTX_OP_PASSPORT_REVOKE as u32;
    drop_pass.aux = issued.tx_id;
    need(ep, &drop_pass, "revoke");
    need_err(ep, &check, VTX_ERR_PASSPORT_REVOKED, "revoked");
    let mut step = MercatusIpcReq::empty();
    step.op = VTX_OP_CONTRACT_TRANSITION as u32;
    step.aux = hired.tx_id;
    step.hire_mode = VTX_AGENT_STATE_ACTIVE;
    need(ep, &step, "active");
    let mut met = bot_req(VTX_OP_BUDGET_METER as u32);
    met.aux = hired.tx_id;
    met.amount = 1000;
    met.vendor_len = put(&mut met.vendor, b"local-ollama");
    met.model_len = put(&mut met.model, b"gpt-oss-20b");
    met.idem_len = put(&mut met.idem, b"meter-1");
    let metered = need(ep, &met, "meter");
    if metered.amount == 0 {
        fail_svc("meter cost", 0);
    }
    let mut extra = MercatusIpcReq::empty();
    extra.op = VTX_OP_BUDGET_ALLOC as u32;
    extra.aux = hired.account_id;
    extra.amount = 10;
    extra.idem_len = put(&mut extra.idem, b"top-1");
    need(ep, &extra, "budget");
    let mut plug = bot_req(VTX_OP_PLUGIN_BIND as u32);
    plug.aux = hired.tx_id;
    plug.tool_mask = 1;
    need(ep, &plug, "plugin");
    let mut done = MercatusIpcReq::empty();
    done.op = VTX_OP_CONTRACT_SETTLE as u32;
    done.aux = hired.tx_id;
    done.hire_mode = VTX_AGENT_STATE_COMPLETED;
    done.idem_len = put(&mut done.idem, b"settle-1");
    let settled = need(ep, &done, "settle");
    if settled.amount == 0 {
        fail_svc("refund", 0);
    }
    let mut sum = MercatusIpcReq::empty();
    sum.op = VTX_OP_MARKET_SUMMARY as u32;
    let summary = need(ep, &sum, "summary");
    if summary.replayed != 0 || summary.available == 0 {
        fail_svc("summary", summary.replayed as i64);
    }
    let mut live = bot_req(VTX_OP_BOT_REGISTER as u32);
    live.flags |= MERCATUS_FLAG_LIVE;
    live.agent_len = put(&mut live.agent, b"bot_live");
    need_err(ep, &live, VTX_ERR_MARKET_DISABLED, "live");
    if vtx_create_account(ep, b"auditor1", VTX_ROLE_AUDITOR, b"Auditor-Key-0001").is_err() {
        fail_svc("auditor", -1);
    }
    if vtx_logout(ep).is_err() {
        fail_svc("logout", -1);
    }
    need_err(ep, &bot_req(VTX_OP_BOT_QUERY as u32), VTX_ERR_UNAUTH, "logged out");
    if vtx_auth(ep, b"auditor1", b"Auditor-Key-0001").is_err() {
        fail_svc("auditor auth", -1);
    }
    need_err(ep, &bot_req(VTX_OP_BOT_REGISTER as u32), VTX_ERR_PRIV_ESCALATION, "auditor register");
    let _ = cap_close(ep);
}

fn drop_caps_and_check() {
    let mut info = ResourceInfo::empty();
    let held = sysinfo_resources(&mut info);
    if held != E_OK {
        fail_svc("res holder", held);
    }
    for handle in 1..64u32 {
        let _ = cap_close(handle);
    }
    let denied = sysinfo_resources(&mut info);
    if denied != E_PERM {
        fail_svc("res denied", denied);
    }
}
