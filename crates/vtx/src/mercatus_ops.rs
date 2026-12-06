//! Service dispatch for opcodes 20..=31.
//! Opcodes 17..=19 stay on the meter, budget, and resource-log path.
use veltrix_abi::{
    MercatusIpcReq, VtxIpcResp, MERCATUS_FLAG_INDEPENDENT, MERCATUS_FLAG_LIVE, MERCATUS_FLAG_LONG_TERM,
    VTX_ERR_INVALID, VTX_ERR_MARKET_DISABLED, VTX_ERR_PRIV_ESCALATION, VTX_ERR_SUSPENDED, VTX_ERR_UNAUTH,
    VTX_OP_BOT_HIRE, VTX_OP_BOT_QUERY, VTX_OP_BOT_REGISTER, VTX_OP_BUDGET_ALLOC, VTX_OP_BUDGET_METER,
    VTX_OP_CONTRACT_SETTLE, VTX_OP_CONTRACT_TRANSITION, VTX_OP_MARKET_SUMMARY, VTX_OP_PASSPORT_ISSUE,
    VTX_OP_PASSPORT_REVOKE, VTX_OP_PASSPORT_VERIFY, VTX_OP_PLUGIN_BIND, VTX_ROLE_AUDITOR,
    VTX_ROLE_ISSUER_ADMIN, VTX_ROLE_STANDARD, VTX_ROLE_SUSPENDED,
};

use crate::mercatus::{
    AgentLifecycleState, BotExecEnv, FundingMode, HireMode, LicenseGrantKind, MercatusEngine,
    UsageMetrics, UsageSource,
};
use crate::{VtxError, VtxLedger, VTX_LIVE_MARKET_ENABLED};
use crate::passport::PPERM_TASK_EXECUTE;

fn fail(status: i64) -> VtxIpcResp {
    let mut resp = VtxIpcResp::empty();
    resp.status = status;
    resp
}

fn from_err(err: VtxError) -> VtxIpcResp {
    fail(err.to_errno())
}

fn field<'a>(buf: &'a [u8], len: u8) -> Result<&'a [u8], VtxError> {
    let n = len as usize;
    if n > buf.len() {
        return Err(VtxError::InvalidInput);
    }
    Ok(&buf[..n])
}

fn exec_env(v: u8) -> Result<BotExecEnv, VtxError> {
    match v {
        0 => Ok(BotExecEnv::PromptOnly),
        1 => Ok(BotExecEnv::VosNativeEl0),
        2 => Ok(BotExecEnv::LocalSubprocessSandbox),
        3 => Ok(BotExecEnv::ContainerSandbox),
        4 => Ok(BotExecEnv::FederatedVosNode),
        _ => Err(VtxError::InvalidInput),
    }
}

fn license(v: u8) -> Result<LicenseGrantKind, VtxError> {
    match v {
        1 => Ok(LicenseGrantKind::SoftwareLicense),
        2 => Ok(LicenseGrantKind::ServiceEntitlement),
        3 => Ok(LicenseGrantKind::DeploymentRight),
        _ => Err(VtxError::InvalidInput),
    }
}

fn allowed(role: u8, op: u64) -> Result<(), i64> {
    if VTX_LIVE_MARKET_ENABLED {
        return Err(VTX_ERR_MARKET_DISABLED);
    }
    if role == VTX_ROLE_SUSPENDED {
        return Err(VTX_ERR_SUSPENDED);
    }
    let query = matches!(
        op,
        VTX_OP_BOT_QUERY | VTX_OP_PASSPORT_VERIFY | VTX_OP_MARKET_SUMMARY
    );
    if role == VTX_ROLE_AUDITOR && !query {
        return Err(VTX_ERR_PRIV_ESCALATION);
    }
    if role != VTX_ROLE_ISSUER_ADMIN && role != VTX_ROLE_STANDARD && role != VTX_ROLE_AUDITOR {
        return Err(VTX_ERR_UNAUTH);
    }
    Ok(())
}

/// Dispatch one Mercatus opcode. `role == 0` is unauthenticated.
pub fn dispatch_mercatus(
    engine: &mut MercatusEngine,
    ledger: &mut VtxLedger,
    caller_account: u64,
    role: u8,
    req: &MercatusIpcReq,
    now_ms: u64,
) -> VtxIpcResp {
    let op = req.op as u64;
    if caller_account == 0 {
        return fail(VTX_ERR_UNAUTH);
    }
    if req.flags & MERCATUS_FLAG_LIVE != 0 {
        return fail(VTX_ERR_MARKET_DISABLED);
    }
    if let Err(status) = allowed(role, op) {
        return fail(status);
    }
    let mut resp = match op {
        VTX_OP_BOT_REGISTER => register(engine, req),
        VTX_OP_BOT_QUERY => query(engine, req),
        VTX_OP_BOT_HIRE => hire(engine, ledger, caller_account, req, now_ms),
        VTX_OP_CONTRACT_TRANSITION => transition(engine, req),
        VTX_OP_BUDGET_ALLOC => topup(engine, ledger, caller_account, req, now_ms),
        VTX_OP_BUDGET_METER => meter(engine, ledger, req, now_ms),
        VTX_OP_PASSPORT_ISSUE => issue(engine, req, now_ms),
        VTX_OP_PASSPORT_VERIFY => verify(engine, req, now_ms),
        VTX_OP_PASSPORT_REVOKE => revoke(engine, req),
        VTX_OP_MARKET_SUMMARY => summary(engine, now_ms),
        VTX_OP_CONTRACT_SETTLE => settle(engine, ledger, req, now_ms),
        VTX_OP_PLUGIN_BIND => bind(engine, req),
        _ => fail(VTX_ERR_INVALID),
    };
    resp.op_code = req.op;
    resp
}

fn register(engine: &mut MercatusEngine, req: &MercatusIpcReq) -> VtxIpcResp {
    let result = (|| {
        engine.register_bot(
            field(&req.agent, req.agent_len)?,
            field(&req.vendor, req.vendor_len)?,
            req.vendor_account,
            field(&req.version, req.version_len)?,
            req.capability_bits,
            field(&req.model, req.model_len)?,
            exec_env(req.exec_env)?,
            field(&req.tool, req.tool_len)?,
            field(&req.plugin, req.plugin_len)?,
            req.data_scope,
            req.req_cpu_ms,
            req.req_mem_mb,
            req.base_hire,
            req.flags & MERCATUS_FLAG_INDEPENDENT != 0,
            req.signature,
        )
    })();
    match result {
        Ok(()) => VtxIpcResp::empty(),
        Err(err) => from_err(err),
    }
}

fn query(engine: &MercatusEngine, req: &MercatusIpcReq) -> VtxIpcResp {
    let agent = match field(&req.agent, req.agent_len) {
        Ok(v) => v,
        Err(err) => return from_err(err),
    };
    match engine.find_bot(agent) {
        Some(bot) => {
            let mut resp = VtxIpcResp::empty();
            let n = (bot.agent_id_len as usize).min(resp.code.len());
            resp.code[..n].copy_from_slice(&bot.agent_id[..n]);
            resp.code_len = n as u32;
            resp.amount = bot.base_hire_units;
            resp
        }
        None => from_err(VtxError::NotFound),
    }
}

fn hire(
    engine: &mut MercatusEngine,
    ledger: &mut VtxLedger,
    caller: u64,
    req: &MercatusIpcReq,
    now_ms: u64,
) -> VtxIpcResp {
    let result = (|| {
        let funding = FundingMode::from_u8(req.funding_mode).ok_or(VtxError::InvalidInput)?;
        engine.hire_bot(
            ledger,
            caller,
            false,
            field(&req.agent, req.agent_len)?,
            field(&req.meeting, req.meeting_len)?,
            req.asset_id,
            HireMode::from_u8(req.hire_mode).ok_or(VtxError::InvalidInput)?,
            license(req.license)?,
            funding,
            funding,
            funding,
            req.amount,
            req.per_task_cap,
            req.base_hire,
            req.max_concurrency,
            req.req_cpu_ms,
            now_ms,
            req.ttl_ms,
            field(&req.idem, req.idem_len)?,
        )
    })();
    match result {
        Ok((contract, budget)) => {
            let mut resp = VtxIpcResp::empty();
            resp.tx_id = contract;
            resp.account_id = budget;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn transition(engine: &mut MercatusEngine, req: &MercatusIpcReq) -> VtxIpcResp {
    let next = match AgentLifecycleState::from_u8(req.hire_mode) {
        Some(v) => v,
        None => return fail(VTX_ERR_INVALID),
    };
    match engine.transition_contract(req.aux, next) {
        Ok(state) => {
            let mut resp = VtxIpcResp::empty();
            resp.role = state as u8;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn topup(
    engine: &mut MercatusEngine,
    ledger: &mut VtxLedger,
    caller: u64,
    req: &MercatusIpcReq,
    now_ms: u64,
) -> VtxIpcResp {
    let idem = match field(&req.idem, req.idem_len) {
        Ok(v) => v,
        Err(err) => return from_err(err),
    };
    match engine.approve_budget_topup(ledger, caller, false, req.aux, req.amount, idem, now_ms) {
        Ok(cap) => {
            let mut resp = VtxIpcResp::empty();
            resp.total = cap;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn meter(
    engine: &mut MercatusEngine,
    ledger: &mut VtxLedger,
    req: &MercatusIpcReq,
    now_ms: u64,
) -> VtxIpcResp {
    let result = (|| {
        let mut usage = UsageMetrics::zero(UsageSource::LocalOllamaActual);
        usage.input_tokens = req.amount;
        usage.exec_ms = req.req_cpu_ms;
        engine.meter_and_debit(
            ledger,
            req.aux,
            field(&req.vendor, req.vendor_len)?,
            field(&req.model, req.model_len)?,
            &usage,
            0,
            field(&req.idem, req.idem_len)?,
            now_ms,
        )
    })();
    match result {
        Ok(cost) => {
            let mut resp = VtxIpcResp::empty();
            resp.amount = cost;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn issue(engine: &mut MercatusEngine, req: &MercatusIpcReq, now_ms: u64) -> VtxIpcResp {
    let perms = if req.permissions == 0 {
        PPERM_TASK_EXECUTE
    } else {
        req.permissions
    };
    let hirer = match field(&req.vendor, req.vendor_len) {
        Ok(v) => v,
        Err(err) => return from_err(err),
    };
    match engine.issue_contract_passport(
        req.aux,
        hirer,
        perms,
        req.tool_mask,
        req.signature,
        now_ms,
        req.ttl_ms,
    ) {
        Ok(p) => {
            let mut resp = VtxIpcResp::empty();
            resp.tx_id = p.passport_id;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn verify(engine: &mut MercatusEngine, req: &MercatusIpcReq, now_ms: u64) -> VtxIpcResp {
    let meeting = match field(&req.meeting, req.meeting_len) {
        Ok(v) if !v.is_empty() => Some(v),
        Ok(_) => None,
        Err(err) => return from_err(err),
    };
    let passport = match engine.passports.get_passport(req.aux) {
        Some(p) => *p,
        None => return from_err(VtxError::NotFound),
    };
    match engine
        .passports
        .verify_passport(&passport, now_ms, meeting, 0, false)
    {
        Ok(()) => VtxIpcResp::empty(),
        Err(err) => from_err(err),
    }
}

fn revoke(engine: &mut MercatusEngine, req: &MercatusIpcReq) -> VtxIpcResp {
    match engine.passports.revoke_passport(req.aux) {
        Ok(()) => VtxIpcResp::empty(),
        Err(err) => from_err(err),
    }
}

fn summary(engine: &MercatusEngine, now_ms: u64) -> VtxIpcResp {
    let sum = engine.summary(now_ms);
    if sum.live_market_enabled {
        return fail(VTX_ERR_MARKET_DISABLED);
    }
    let mut resp = VtxIpcResp::empty();
    resp.replayed = 0;
    resp.available = sum.bots_registered as u64;
    resp.frozen = sum.contracts_active as u64;
    resp.total = sum.budgets_active as u64;
    resp.consumed = sum.total_meter_events;
    resp
}

fn settle(
    engine: &mut MercatusEngine,
    ledger: &mut VtxLedger,
    req: &MercatusIpcReq,
    now_ms: u64,
) -> VtxIpcResp {
    let state = match AgentLifecycleState::from_u8(req.hire_mode) {
        Some(v) => v,
        None => return fail(VTX_ERR_INVALID),
    };
    let idem = match field(&req.idem, req.idem_len) {
        Ok(v) => v,
        Err(err) => return from_err(err),
    };
    match engine.settle_and_close_contract(ledger, req.aux, state, idem, now_ms) {
        Ok(refund) => {
            let mut resp = VtxIpcResp::empty();
            resp.amount = refund;
            resp
        }
        Err(err) => from_err(err),
    }
}

fn bind(engine: &mut MercatusEngine, req: &MercatusIpcReq) -> VtxIpcResp {
    let result = (|| {
        engine.bind_plugin_bot(
            field(&req.plugin, req.plugin_len)?,
            req.aux,
            req.tool_mask,
            field(&req.tool, req.tool_len)?,
            field(&req.vendor, req.vendor_len)?,
            field(&req.meeting, req.meeting_len)?,
            req.flags & MERCATUS_FLAG_LONG_TERM != 0,
        )
    })();
    match result {
        Ok(id) => {
            let mut resp = VtxIpcResp::empty();
            resp.tx_id = id;
            resp
        }
        Err(err) => from_err(err),
    }
}
