//! Host (`std`) thread-safe atomic engine with dual-slot A/B snapshots + append-only WAL.
//! Guarantees serialized atomic commits across concurrent threads and crash/corruption recovery.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::codec::{
    decode_snapshot_into, decode_wal_stream_into, encode_snapshot, encode_wal_frame,
    validate_snapshot_header, WalOpRecord, WalRecoveryStats,
};
use crate::ledger::{
    Account, AccountRole, AssetDef, AuditRecord, AuditVerifyReport, ConservationReport,
    LedgerStatus, TxReceipt, VtxLedger, WalletSnapshot,
};
use crate::{derive_auth_verifier, VtxError};

const SNAP_BUF_CAP: usize = 256 * 1024;
const WAL_FRAME_BUF_CAP: usize = 512;

#[derive(Clone, Debug)]
pub struct RecoveryInfo {
    pub recovered_from_snapshot: bool,
    pub snapshot_slot: &'static str,
    pub snapshot_gen: u64,
    pub wal_stats: WalRecoveryStats,
}

struct EngineInner {
    dir: PathBuf,
    ledger: Box<VtxLedger>,
    snap_gen: u64,
    recovery: RecoveryInfo,
}

#[derive(Clone)]
pub struct VtxEngine {
    inner: Arc<Mutex<EngineInner>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn copy_bounded(dst: &mut [u8], src: &[u8]) -> u8 {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n as u8
}

impl VtxEngine {
    /// Open or initialize a durable VTX ledger directory with dual-slot A/B snapshots + WAL.
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self, VtxError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|_| VtxError::StorageCorrupt)?;

        let snap_a_path = dir.join("snap_a.bin");
        let snap_b_path = dir.join("snap_b.bin");
        let wal_path = dir.join("journal.wal");

        let mut ledger = Box::new(VtxLedger::new_const());

        let bytes_a = fs::read(&snap_a_path).ok();
        let bytes_b = fs::read(&snap_b_path).ok();

        let gen_a = bytes_a
            .as_deref()
            .and_then(|b| validate_snapshot_header(b).ok().map(|(g, _)| g));
        let gen_b = bytes_b
            .as_deref()
            .and_then(|b| validate_snapshot_header(b).ok().map(|(g, _)| g));

        let mut chosen_slot = "none";
        let mut chosen_gen = 0u64;
        let mut recovered_from_snapshot = false;

        // Try highest valid generation first; fall back to the other slot if verification fails.
        let candidates: [(&'static str, Option<u64>, Option<&[u8]>); 2] = match (gen_a, gen_b) {
            (Some(ga), Some(gb)) if gb > ga => [
                ("snap_b.bin", Some(gb), bytes_b.as_deref()),
                ("snap_a.bin", Some(ga), bytes_a.as_deref()),
            ],
            _ => [
                ("snap_a.bin", gen_a, bytes_a.as_deref()),
                ("snap_b.bin", gen_b, bytes_b.as_deref()),
            ],
        };

        for (slot_name, g_opt, data_opt) in candidates {
            if let (Some(_g), Some(data)) = (g_opt, data_opt) {
                if let Ok(decoded_gen) = decode_snapshot_into(data, &mut ledger) {
                    chosen_slot = slot_name;
                    chosen_gen = decoded_gen;
                    recovered_from_snapshot = true;
                    break;
                }
            }
        }

        // If snapshots exist on disk but BOTH failed integrity checks and NO WAL exists -> fail closed!
        let has_wal = wal_path.exists();
        if !recovered_from_snapshot
            && (bytes_a.is_some() || bytes_b.is_some())
            && !has_wal
        {
            return Err(VtxError::StorageCorrupt);
        }

        let mut wal_stats = WalRecoveryStats {
            frames_applied: 0,
            frames_skipped_already_in_snap: 0,
            torn_tail_bytes: 0,
            last_seq: ledger.last_audit_seq,
        };
        if has_wal {
            let wal_bytes = fs::read(&wal_path).map_err(|_| VtxError::StorageCorrupt)?;
            if !wal_bytes.is_empty() {
                wal_stats = decode_wal_stream_into(&wal_bytes, &mut ledger)?;
            }
        }

        let recovery = RecoveryInfo {
            recovered_from_snapshot,
            snapshot_slot: chosen_slot,
            snapshot_gen: chosen_gen,
            wal_stats,
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(EngineInner {
                dir,
                ledger,
                snap_gen: chosen_gen,
                recovery,
            })),
        })
    }

    pub fn recovery_info(&self) -> RecoveryInfo {
        self.inner.lock().unwrap().recovery.clone()
    }

    pub fn status(&self) -> LedgerStatus {
        self.inner.lock().unwrap().ledger.status()
    }

    fn persist_wal_and_snapshot(
        guard: &mut EngineInner,
        wal_rec: Option<&WalOpRecord>,
    ) -> Result<(), VtxError> {
        if let Some(rec) = wal_rec {
            let mut frame = [0u8; WAL_FRAME_BUF_CAP];
            let n = encode_wal_frame(guard.ledger.last_audit_seq, rec, &mut frame)?;
            let wal_path = guard.dir.join("journal.wal");
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&wal_path)
                .map_err(|_| VtxError::StorageCorrupt)?;
            f.write_all(&frame[..n])
                .and_then(|_| f.sync_data())
                .map_err(|_| VtxError::StorageCorrupt)?;
        }

        let next_gen = guard
            .snap_gen
            .checked_add(1)
            .ok_or(VtxError::ArithmeticOverflow)?;
        let mut buf = vec![0u8; SNAP_BUF_CAP];
        let n = encode_snapshot(&guard.ledger, next_gen, &mut buf)?;

        let slot = if next_gen % 2 == 1 {
            "snap_a.bin"
        } else {
            "snap_b.bin"
        };
        let tmp_path = guard.dir.join(format!("{slot}.tmp"));
        let final_path = guard.dir.join(slot);
        {
            let mut f = File::create(&tmp_path).map_err(|_| VtxError::StorageCorrupt)?;
            f.write_all(&buf[..n])
                .and_then(|_| f.sync_all())
                .map_err(|_| VtxError::StorageCorrupt)?;
        }
        fs::rename(&tmp_path, &final_path).map_err(|_| VtxError::StorageCorrupt)?;
        guard.snap_gen = next_gen;
        Ok(())
    }

    pub fn bootstrap_genesis(
        &self,
        issuer_code: &[u8],
        issuer_token: &[u8],
    ) -> Result<u64, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let id = g.ledger.bootstrap_genesis(issuer_code, issuer_token, ts)?;
        let mut rec = WalOpRecord::empty(1);
        rec.now_ms = ts;
        rec.code_len = copy_bounded(&mut rec.code, issuer_code);
        rec.auth_verifier = derive_auth_verifier(issuer_code, issuer_token);
        Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
        Ok(id)
    }

    pub fn authenticate(&self, code: &[u8], token: &[u8]) -> Result<Account, VtxError> {
        let g = self.inner.lock().unwrap();
        g.ledger.authenticate(code, token)
    }

    pub fn find_account_by_code(&self, code: &[u8]) -> Option<Account> {
        self.inner.lock().unwrap().ledger.find_account_by_code(code)
    }

    pub fn find_asset_by_symbol(&self, sym: &[u8]) -> Option<AssetDef> {
        self.inner.lock().unwrap().ledger.find_asset_by_symbol(sym)
    }

    pub fn create_account(
        &self,
        actor_id: u64,
        code: &[u8],
        role: AccountRole,
        token: &[u8],
    ) -> Result<Account, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g.ledger.create_account(actor_id, code, role, token, ts);
        match res {
            Ok(acct) => {
                let mut rec = WalOpRecord::empty(2);
                rec.role = role as u8;
                rec.actor_id = actor_id;
                rec.now_ms = ts;
                rec.code_len = copy_bounded(&mut rec.code, code);
                rec.auth_verifier = acct.auth_verifier;
                Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                Ok(acct)
            }
            Err(e) => {
                // Persist denied audit event snapshot if audit log advanced
                let _ = Self::persist_wal_and_snapshot(&mut g, None);
                Err(e)
            }
        }
    }

    pub fn register_asset(
        &self,
        actor_id: u64,
        symbol: &[u8],
        unit_name: &[u8],
        max_supply: u64,
        flags: u32,
    ) -> Result<AssetDef, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .register_asset(actor_id, symbol, unit_name, max_supply, flags, ts);
        match res {
            Ok(asset) => {
                let mut rec = WalOpRecord::empty(3);
                rec.actor_id = actor_id;
                rec.amount = max_supply;
                rec.flags = flags;
                rec.now_ms = ts;
                rec.symbol_len = copy_bounded(&mut rec.symbol, symbol);
                rec.unit_len = copy_bounded(&mut rec.unit, unit_name);
                Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                Ok(asset)
            }
            Err(e) => {
                let _ = Self::persist_wal_and_snapshot(&mut g, None);
                Err(e)
            }
        }
    }

    pub fn balance(&self, account_id: u64, asset_id: u32) -> Result<WalletSnapshot, VtxError> {
        self.inner.lock().unwrap().ledger.balance(account_id, asset_id)
    }

    pub fn mint(
        &self,
        actor_id: u64,
        to_account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .mint(actor_id, to_account_id, asset_id, amount, idem_key, ts);
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(4);
                    rec.actor_id = actor_id;
                    rec.to_id = to_account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                let _ = Self::persist_wal_and_snapshot(&mut g, None);
                Err(e)
            }
        }
    }

    pub fn transfer(
        &self,
        actor_id: u64,
        from_account_id: u64,
        to_account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g.ledger.transfer(
            actor_id,
            from_account_id,
            to_account_id,
            asset_id,
            amount,
            idem_key,
            ts,
        );
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(5);
                    rec.actor_id = actor_id;
                    rec.from_id = from_account_id;
                    rec.to_id = to_account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                if e == VtxError::Unauthorized {
                    let _ = Self::persist_wal_and_snapshot(&mut g, None);
                }
                Err(e)
            }
        }
    }

    pub fn freeze(
        &self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .freeze(actor_id, account_id, asset_id, amount, idem_key, ts);
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(6);
                    rec.actor_id = actor_id;
                    rec.from_id = account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                if e == VtxError::Unauthorized {
                    let _ = Self::persist_wal_and_snapshot(&mut g, None);
                }
                Err(e)
            }
        }
    }

    pub fn unfreeze(
        &self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .unfreeze(actor_id, account_id, asset_id, amount, idem_key, ts);
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(7);
                    rec.actor_id = actor_id;
                    rec.from_id = account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                if e == VtxError::Unauthorized {
                    let _ = Self::persist_wal_and_snapshot(&mut g, None);
                }
                Err(e)
            }
        }
    }

    pub fn consume(
        &self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .consume(actor_id, account_id, asset_id, amount, idem_key, ts);
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(8);
                    rec.actor_id = actor_id;
                    rec.from_id = account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                if e == VtxError::Unauthorized {
                    let _ = Self::persist_wal_and_snapshot(&mut g, None);
                }
                Err(e)
            }
        }
    }

    pub fn burn(
        &self,
        actor_id: u64,
        account_id: u64,
        asset_id: u32,
        amount: u64,
        idem_key: &[u8],
    ) -> Result<TxReceipt, VtxError> {
        let mut g = self.inner.lock().unwrap();
        let ts = now_ms();
        let res = g
            .ledger
            .burn(actor_id, account_id, asset_id, amount, idem_key, ts);
        match res {
            Ok(receipt) => {
                if !receipt.replayed {
                    let mut rec = WalOpRecord::empty(9);
                    rec.actor_id = actor_id;
                    rec.from_id = account_id;
                    rec.asset_id = asset_id;
                    rec.amount = amount;
                    rec.now_ms = ts;
                    rec.idem_len = copy_bounded(&mut rec.idem, idem_key);
                    Self::persist_wal_and_snapshot(&mut g, Some(&rec))?;
                }
                Ok(receipt)
            }
            Err(e) => {
                if e == VtxError::Unauthorized {
                    let _ = Self::persist_wal_and_snapshot(&mut g, None);
                }
                Err(e)
            }
        }
    }

    pub fn verify_conservation(&self) -> Result<ConservationReport, VtxError> {
        self.inner.lock().unwrap().ledger.verify_conservation()
    }

    pub fn verify_audit_chain(&self) -> Result<AuditVerifyReport, VtxError> {
        self.inner.lock().unwrap().ledger.verify_audit_chain()
    }

    pub fn get_audit_record(&self, seq: u64) -> Option<AuditRecord> {
        self.inner.lock().unwrap().ledger.get_audit_record(seq)
    }

    /// Execute a read-only inspection closure against the underlying ledger.
    pub fn inspect_ledger<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&VtxLedger) -> R,
    {
        let g = self.inner.lock().unwrap();
        f(&g.ledger)
    }
}
