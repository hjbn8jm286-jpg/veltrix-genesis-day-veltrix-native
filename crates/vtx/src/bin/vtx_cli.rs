//! VTX Genesis 0.0.1 — Host Interactive & Scripted Command-Line Interface (`vtx-cli`).
//! Runs directly against the real Rust double-entry integer ledger with A/B snapshot + WAL persistence.

use std::env;
use std::io::{self, BufRead, Write};
use std::process;

use veltrix_abi::VTX_ASSET_FLAG_ISOLATED_TEST;
use veltrix_vtx::{AccountRole, VtxEngine, VTX_ENVIRONMENT, VTX_LIVE_MARKET_ENABLED, VTX_VERSION};

fn hex_prefix(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn print_help() {
    println!("VTX Genesis {VTX_VERSION} CLI (env={VTX_ENVIRONMENT}, live_market={VTX_LIVE_MARKET_ENABLED})");
    println!("Usage: vtx-cli --dir <ledger_dir> <command> [args...]");
    println!("Commands:");
    println!("  init <issuer_code> <issuer_token>");
    println!("  status");
    println!("  account create <actor> <token> <new_code> <standard|auditor|issuer_admin> <new_token>");
    println!("  asset register <actor> <token> <symbol> <unit> <max_supply>");
    println!("  mint <actor> <token> <to_code> <symbol> <amount_u64> <idem_key>");
    println!("  balance <account_code> <symbol>");
    println!("  transfer <from_code> <token> <to_code> <symbol> <amount_u64> <idem_key>");
    println!("  freeze <actor> <token> <target_code> <symbol> <amount_u64> <idem_key>");
    println!("  unfreeze <actor> <token> <target_code> <symbol> <amount_u64> <idem_key>");
    println!("  consume <account_code> <token> <symbol> <amount_u64> <idem_key>");
    println!("  burn <account_code> <token> <symbol> <amount_u64> <idem_key>");
    println!("  verify");
    println!("  audit [count]");
    println!("  repl");
}

fn run_command(engine: &VtxEngine, args: &[String]) -> Result<(), String> {
    if args.is_empty() || args[0] == "help" {
        print_help();
        return Ok(());
    }
    match args[0].as_str() {
        "init" => {
            if args.len() != 3 {
                return Err("usage: init <issuer_code> <issuer_token>".into());
            }
            let id = engine
                .bootstrap_genesis(args[1].as_bytes(), args[2].as_bytes())
                .map_err(|e| format!("init failed: {}", e.as_str()))?;
            println!(
                "vtx: genesis initialized issuer={} id={} env={} live_market={}",
                args[1], id, VTX_ENVIRONMENT, VTX_LIVE_MARKET_ENABLED
            );
            Ok(())
        }
        "status" => {
            let st = engine.status();
            let rec = engine.recovery_info();
            println!(
                "vtx: version={} env={} live_market={} bootstrapped={} accounts={} assets={} wallets={} txs={} audit_seq={} snap={} gen={} wal_applied={} torn_tail={}",
                VTX_VERSION,
                VTX_ENVIRONMENT,
                st.live_market_enabled,
                st.bootstrapped,
                st.account_count,
                st.asset_count,
                st.wallet_count,
                st.tx_count,
                st.audit_seq,
                rec.snapshot_slot,
                rec.snapshot_gen,
                rec.wal_stats.frames_applied,
                rec.wal_stats.torn_tail_bytes
            );
            Ok(())
        }
        "account" => {
            if args.len() != 7 || args[1] != "create" {
                return Err("usage: account create <actor> <token> <new_code> <standard|auditor|issuer_admin> <new_token>".into());
            }
            let actor = engine
                .authenticate(args[2].as_bytes(), args[3].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let role = match args[5].as_str() {
                "standard" => AccountRole::Standard,
                "auditor" => AccountRole::Auditor,
                "issuer_admin" => AccountRole::IssuerAdmin,
                _ => return Err("role must be standard|auditor|issuer_admin".into()),
            };
            let acct = engine
                .create_account(actor.account_id, args[4].as_bytes(), role, args[6].as_bytes())
                .map_err(|e| format!("account create failed: {}", e.as_str()))?;
            println!(
                "vtx: account created id={} code={} role={} fp={}",
                acct.account_id,
                acct.code_str(),
                acct.role.as_str(),
                hex_prefix(&acct.identity_fingerprint[..8])
            );
            Ok(())
        }
        "asset" => {
            if args.len() != 7 || args[1] != "register" {
                return Err("usage: asset register <actor> <token> <symbol> <unit> <max_supply>".into());
            }
            let actor = engine
                .authenticate(args[2].as_bytes(), args[3].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let max_supply: u64 = args[6]
                .parse()
                .map_err(|_| "max_supply must be an unsigned integer".to_string())?;
            let asset = engine
                .register_asset(
                    actor.account_id,
                    args[4].as_bytes(),
                    args[5].as_bytes(),
                    max_supply,
                    VTX_ASSET_FLAG_ISOLATED_TEST,
                )
                .map_err(|e| format!("asset register failed: {}", e.as_str()))?;
            println!(
                "vtx: asset registered id={} symbol={} max_supply={} isolated_test=true",
                asset.asset_id,
                asset.symbol_str(),
                asset.max_supply
            );
            Ok(())
        }
        "mint" => {
            if args.len() != 7 {
                return Err("usage: mint <actor> <token> <to_code> <symbol> <amount> <idem_key>".into());
            }
            let actor = engine
                .authenticate(args[1].as_bytes(), args[2].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let to = engine
                .find_account_by_code(args[3].as_bytes())
                .ok_or("target account not found")?;
            let asset = engine
                .find_asset_by_symbol(args[4].as_bytes())
                .ok_or("asset not found")?;
            let amount: u64 = args[5]
                .parse()
                .map_err(|_| "amount must be positive u64 integer".to_string())?;
            let r = engine
                .mint(
                    actor.account_id,
                    to.account_id,
                    asset.asset_id,
                    amount,
                    args[6].as_bytes(),
                )
                .map_err(|e| format!("mint failed: {}", e.as_str()))?;
            println!(
                "vtx: minted amount={} {} -> {} tx_id={} audit_seq={} replayed={}",
                amount,
                asset.symbol_str(),
                to.code_str(),
                r.tx_id,
                r.audit_seq,
                r.replayed
            );
            Ok(())
        }
        "balance" => {
            if args.len() != 3 {
                return Err("usage: balance <account_code> <symbol>".into());
            }
            let acct = engine
                .find_account_by_code(args[1].as_bytes())
                .ok_or("account not found")?;
            let asset = engine
                .find_asset_by_symbol(args[2].as_bytes())
                .ok_or("asset not found")?;
            let b = engine
                .balance(acct.account_id, asset.asset_id)
                .map_err(|e| format!("balance failed: {}", e.as_str()))?;
            println!(
                "vtx: balance account={} asset={} available={} frozen={} total={}",
                acct.code_str(),
                asset.symbol_str(),
                b.available,
                b.frozen,
                b.total
            );
            Ok(())
        }
        "transfer" => {
            if args.len() != 7 {
                return Err("usage: transfer <from_code> <token> <to_code> <symbol> <amount> <idem_key>".into());
            }
            let from = engine
                .authenticate(args[1].as_bytes(), args[2].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let to = engine
                .find_account_by_code(args[3].as_bytes())
                .ok_or("recipient account not found")?;
            let asset = engine
                .find_asset_by_symbol(args[4].as_bytes())
                .ok_or("asset not found")?;
            let amount: u64 = args[5]
                .parse()
                .map_err(|_| "amount must be positive u64 integer".to_string())?;
            let r = engine
                .transfer(
                    from.account_id,
                    from.account_id,
                    to.account_id,
                    asset.asset_id,
                    amount,
                    args[6].as_bytes(),
                )
                .map_err(|e| format!("transfer failed: {}", e.as_str()))?;
            println!(
                "vtx: transferred amount={} {} {} -> {} tx_id={} audit_seq={} replayed={}",
                amount,
                asset.symbol_str(),
                from.code_str(),
                to.code_str(),
                r.tx_id,
                r.audit_seq,
                r.replayed
            );
            Ok(())
        }
        "freeze" | "unfreeze" => {
            if args.len() != 7 {
                return Err(format!("usage: {} <actor> <token> <target_code> <symbol> <amount> <idem_key>", args[0]));
            }
            let actor = engine
                .authenticate(args[1].as_bytes(), args[2].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let target = engine
                .find_account_by_code(args[3].as_bytes())
                .ok_or("target account not found")?;
            let asset = engine
                .find_asset_by_symbol(args[4].as_bytes())
                .ok_or("asset not found")?;
            let amount: u64 = args[5]
                .parse()
                .map_err(|_| "amount must be positive u64 integer".to_string())?;
            let r = if args[0] == "freeze" {
                engine.freeze(actor.account_id, target.account_id, asset.asset_id, amount, args[6].as_bytes())
            } else {
                engine.unfreeze(actor.account_id, target.account_id, asset.asset_id, amount, args[6].as_bytes())
            }
            .map_err(|e| format!("{} failed: {}", args[0], e.as_str()))?;
            println!(
                "vtx: {} amount={} {} account={} tx_id={} audit_seq={} replayed={}",
                args[0],
                amount,
                asset.symbol_str(),
                target.code_str(),
                r.tx_id,
                r.audit_seq,
                r.replayed
            );
            Ok(())
        }
        "consume" | "burn" => {
            if args.len() != 6 {
                return Err(format!("usage: {} <account_code> <token> <symbol> <amount> <idem_key>", args[0]));
            }
            let acct = engine
                .authenticate(args[1].as_bytes(), args[2].as_bytes())
                .map_err(|e| format!("auth failed: {}", e.as_str()))?;
            let asset = engine
                .find_asset_by_symbol(args[3].as_bytes())
                .ok_or("asset not found")?;
            let amount: u64 = args[4]
                .parse()
                .map_err(|_| "amount must be positive u64 integer".to_string())?;
            let r = if args[0] == "consume" {
                engine.consume(acct.account_id, acct.account_id, asset.asset_id, amount, args[5].as_bytes())
            } else {
                engine.burn(acct.account_id, acct.account_id, asset.asset_id, amount, args[5].as_bytes())
            }
            .map_err(|e| format!("{} failed: {}", args[0], e.as_str()))?;
            println!(
                "vtx: {} amount={} {} account={} tx_id={} audit_seq={} replayed={}",
                args[0],
                amount,
                asset.symbol_str(),
                acct.code_str(),
                r.tx_id,
                r.audit_seq,
                r.replayed
            );
            Ok(())
        }
        "verify" => {
            let c = engine
                .verify_conservation()
                .map_err(|e| format!("conservation FAIL: {}", e.as_str()))?;
            let a = engine
                .verify_audit_chain()
                .map_err(|e| format!("audit chain FAIL: {}", e.as_str()))?;
            println!(
                "vtx: VERIFY OK conservation(assets={} wallets={} txs={} reconciled={} circ={}) audit_chain(records={} tail={})",
                c.assets_checked,
                c.wallets_checked,
                c.journal_txs_checked,
                c.journal_reconciled,
                c.total_circulating_all_assets,
                a.records_verified,
                hex_prefix(&a.tail_hash[..8])
            );
            Ok(())
        }
        "audit" => {
            let count: u64 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(20);
            let total = engine.status().audit_seq;
            let start = total.saturating_sub(count).saturating_add(1).max(1);
            for seq in start..=total {
                if let Some(rec) = engine.get_audit_record(seq) {
                    println!(
                        "seq={} op={} outcome={} actor={} from={} to={} asset={} amt={} tx={} hash={}",
                        rec.seq,
                        rec.op.as_str(),
                        rec.outcome.as_str(),
                        rec.actor_account_id,
                        rec.from_account_id,
                        rec.to_account_id,
                        rec.asset_id,
                        rec.amount,
                        rec.tx_id,
                        hex_prefix(&rec.record_hash[..8])
                    );
                }
            }
            Ok(())
        }
        "repl" => {
            println!("VTX Genesis {VTX_VERSION} interactive REPL (env={VTX_ENVIRONMENT}). Type 'help' or 'exit'.");
            let stdin = io::stdin();
            let mut stdout = io::stdout();
            for line in stdin.lock().lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(_) => break,
                };
                let parts: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
                if parts.is_empty() {
                    print!("vtx> ");
                    let _ = stdout.flush();
                    continue;
                }
                if parts[0] == "exit" || parts[0] == "quit" {
                    break;
                }
                if let Err(err) = run_command(engine, &parts) {
                    eprintln!("ERROR: {err}");
                }
                print!("vtx> ");
                let _ = stdout.flush();
            }
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (try 'help')")),
    }
}

fn main() {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.is_empty() || raw[0] == "--help" || raw[0] == "-h" {
        print_help();
        return;
    }

    let mut dir = String::from("./vtx-ledger-data");
    let mut cmd_start = 0usize;
    if raw.len() >= 2 && raw[0] == "--dir" {
        dir = raw[1].clone();
        cmd_start = 2;
    }

    let engine = match VtxEngine::open(&dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("FATAL: failed to open ledger at '{dir}': {}", e.as_str());
            process::exit(1);
        }
    };

    if let Err(err) = run_command(&engine, &raw[cmd_start..]) {
        eprintln!("ERROR: {err}");
        process::exit(2);
    }
}
