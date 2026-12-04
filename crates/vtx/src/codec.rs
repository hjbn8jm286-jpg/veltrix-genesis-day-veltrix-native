//! Pure `#![no_std]` compact binary snapshot (`VTXS`) and WAL frame (`VTXW`) codec
//! with CRC32 + SHA-256 integrity checks and torn-tail crash recovery.

use veltrix_abi::crc32;
use veltrix_abi::vmail_crypto::{ct_eq_32, sha256};
use veltrix_abi::{VTX_MAX_CODE_LEN, VTX_MAX_IDEM_LEN, VTX_MAX_SYMBOL_LEN, VTX_MAX_UNIT_LEN};

use crate::ledger::{
    Account, AccountRole, AssetDef, AuditOp, AuditOutcome, AuditRecord, IdempotencyEntry,
    JournalTx, TxKind, VtxLedger, Wallet, MAX_ACCOUNTS, MAX_ASSETS, MAX_AUDIT, MAX_IDEMPOTENCY,
    MAX_JOURNAL, MAX_WALLETS,
};
use crate::VtxError;

pub const SNAP_MAGIC: [u8; 4] = *b"VTXS";
pub const SNAP_VERSION: u32 = 1;
pub const SNAP_HEADER_SIZE: usize = 56;

pub const WAL_MAGIC: [u8; 4] = *b"VTXW";
pub const WAL_VERSION: u16 = 1;
pub const WAL_FRAME_HEADER_SIZE: usize = 20;

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, src: &[u8]) -> Result<(), VtxError> {
        let end = self.pos.checked_add(src.len()).ok_or(VtxError::ArithmeticOverflow)?;
        if end > self.buf.len() {
            return Err(VtxError::CapacityExceeded);
        }
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    fn write_u8(&mut self, v: u8) -> Result<(), VtxError> {
        self.write_bytes(&[v])
    }

    fn write_u16(&mut self, v: u16) -> Result<(), VtxError> {
        self.write_bytes(&v.to_le_bytes())
    }

    fn write_u32(&mut self, v: u32) -> Result<(), VtxError> {
        self.write_bytes(&v.to_le_bytes())
    }

    fn write_u64(&mut self, v: u64) -> Result<(), VtxError> {
        self.write_bytes(&v.to_le_bytes())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], VtxError> {
        let end = self.pos.checked_add(len).ok_or(VtxError::StorageCorrupt)?;
        if end > self.buf.len() {
            return Err(VtxError::StorageCorrupt);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, VtxError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, VtxError> {
        let s = self.read_exact(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, VtxError> {
        let s = self.read_exact(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, VtxError> {
        let s = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
}

/// Encode only active records of `VtxLedger` into a self-verifying `VTXS` snapshot.
/// Layout:
///   [0..4]   magic "VTXS"
///   [4..8]   version u32 LE (=1)
///   [8..16]  generation u64 LE
///   [16..20] payload_len u32 LE
///   [20..24] payload_crc32 u32 LE
///   [24..56] payload_sha256 [u8; 32]
///   [56..]   payload bytes
pub fn encode_snapshot(
    ledger: &VtxLedger,
    generation: u64,
    out: &mut [u8],
) -> Result<usize, VtxError> {
    if out.len() < SNAP_HEADER_SIZE {
        return Err(VtxError::CapacityExceeded);
    }
    let payload_len = {
        let mut w = Writer::new(&mut out[SNAP_HEADER_SIZE..]);
        w.write_u8(if ledger.bootstrapped { 1 } else { 0 })?;
        w.write_u8(if ledger.journal_truncated { 1 } else { 0 })?;
        w.write_u16(0)?;
        w.write_u64(ledger.next_account_id)?;
        w.write_u32(ledger.next_asset_id)?;
        w.write_u64(ledger.next_tx_id)?;
        w.write_u32(ledger.idem_write_cursor as u32)?;
        w.write_u64(ledger.last_audit_seq)?;
        w.write_bytes(&ledger.last_audit_hash)?;

        // Accounts
        let mut acct_count = 0u32;
        for a in ledger.accounts.iter() {
            if a.used {
                acct_count += 1;
            }
        }
        w.write_u32(acct_count)?;
        for a in ledger.accounts.iter() {
            if !a.used {
                continue;
            }
            w.write_u64(a.account_id)?;
            w.write_u8(a.code_len)?;
            w.write_bytes(&a.code)?;
            w.write_u8(a.role as u8)?;
            w.write_u8(if a.active { 1 } else { 0 })?;
            w.write_u32(a.permissions)?;
            w.write_u64(a.created_ms)?;
            w.write_bytes(&a.auth_verifier)?;
            w.write_bytes(&a.identity_fingerprint)?;
        }

        // Assets
        let mut asset_count = 0u32;
        for a in ledger.assets.iter() {
            if a.used {
                asset_count += 1;
            }
        }
        w.write_u32(asset_count)?;
        for a in ledger.assets.iter() {
            if !a.used {
                continue;
            }
            w.write_u32(a.asset_id)?;
            w.write_u8(a.symbol_len)?;
            w.write_bytes(&a.symbol)?;
            w.write_u8(a.unit_len)?;
            w.write_bytes(&a.unit)?;
            w.write_u32(a.flags)?;
            w.write_u8(if a.active { 1 } else { 0 })?;
            w.write_u64(a.max_supply)?;
            w.write_u64(a.total_minted)?;
            w.write_u64(a.total_burned)?;
            w.write_u64(a.total_consumed)?;
            w.write_u64(a.circulating_supply)?;
            w.write_u64(a.created_ms)?;
        }

        // Wallets
        let mut wallet_count = 0u32;
        for wl in ledger.wallets.iter() {
            if wl.used {
                wallet_count += 1;
            }
        }
        w.write_u32(wallet_count)?;
        for wl in ledger.wallets.iter() {
            if !wl.used {
                continue;
            }
            w.write_u64(wl.account_id)?;
            w.write_u32(wl.asset_id)?;
            w.write_u64(wl.available)?;
            w.write_u64(wl.frozen)?;
        }

        // Idempotency entries
        let mut idem_count = 0u32;
        for ie in ledger.idempotency.iter() {
            if ie.used {
                idem_count += 1;
            }
        }
        w.write_u32(idem_count)?;
        for ie in ledger.idempotency.iter() {
            if !ie.used {
                continue;
            }
            w.write_u64(ie.actor_account_id)?;
            w.write_u8(ie.kind as u8)?;
            w.write_bytes(&ie.key_hash)?;
            w.write_bytes(&ie.request_digest)?;
            w.write_u64(ie.tx_id)?;
            w.write_u64(ie.audit_seq)?;
        }

        // Journal
        w.write_u32(ledger.journal_count as u32)?;
        for i in 0..ledger.journal_count {
            let tx = &ledger.journal[i];
            w.write_u64(tx.tx_id)?;
            w.write_u8(tx.kind as u8)?;
            w.write_u32(tx.asset_id)?;
            w.write_u64(tx.debit_account_id)?;
            w.write_u8(tx.debit_bucket)?;
            w.write_u64(tx.credit_account_id)?;
            w.write_u8(tx.credit_bucket)?;
            w.write_u64(tx.debit_amount)?;
            w.write_u64(tx.credit_amount)?;
            w.write_u64(tx.actor_account_id)?;
            w.write_u64(tx.timestamp_ms)?;
        }

        // Audit chain
        w.write_u32(ledger.audit_count as u32)?;
        for i in 0..ledger.audit_count {
            let rec = &ledger.audit[i];
            w.write_u64(rec.seq)?;
            w.write_u64(rec.timestamp_ms)?;
            w.write_u8(rec.op as u8)?;
            w.write_u8(rec.outcome as u8)?;
            w.write_u64(rec.actor_account_id)?;
            w.write_u64(rec.from_account_id)?;
            w.write_u64(rec.to_account_id)?;
            w.write_u32(rec.asset_id)?;
            w.write_u64(rec.amount)?;
            w.write_u64(rec.tx_id)?;
            w.write_bytes(&rec.idem_prefix)?;
            w.write_bytes(&rec.prev_hash)?;
            w.write_bytes(&rec.record_hash)?;
        }

        w.pos
    };

    let payload = &out[SNAP_HEADER_SIZE..SNAP_HEADER_SIZE + payload_len];
    let c32 = crc32(payload);
    let digest = sha256(payload);

    out[0..4].copy_from_slice(&SNAP_MAGIC);
    out[4..8].copy_from_slice(&SNAP_VERSION.to_le_bytes());
    out[8..16].copy_from_slice(&generation.to_le_bytes());
    out[16..20].copy_from_slice(&(payload_len as u32).to_le_bytes());
    out[20..24].copy_from_slice(&c32.to_le_bytes());
    out[24..56].copy_from_slice(&digest);

    Ok(SNAP_HEADER_SIZE + payload_len)
}

/// Inspect snapshot header and verify CRC32 + SHA-256 without mutating any ledger.
pub fn validate_snapshot_header(data: &[u8]) -> Result<(u64, usize), VtxError> {
    if data.len() < SNAP_HEADER_SIZE {
        return Err(VtxError::StorageCorrupt);
    }
    if data[0..4] != SNAP_MAGIC {
        return Err(VtxError::StorageCorrupt);
    }
    let ver = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    if ver != SNAP_VERSION {
        return Err(VtxError::StorageCorrupt);
    }
    let gen = u64::from_le_bytes([
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
    ]);
    let payload_len = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
    let stored_crc = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let mut stored_sha = [0u8; 32];
    stored_sha.copy_from_slice(&data[24..56]);

    let total = SNAP_HEADER_SIZE
        .checked_add(payload_len)
        .ok_or(VtxError::StorageCorrupt)?;
    if data.len() < total {
        return Err(VtxError::StorageCorrupt);
    }
    let payload = &data[SNAP_HEADER_SIZE..total];
    if crc32(payload) != stored_crc {
        return Err(VtxError::StorageCorrupt);
    }
    let calc_sha = sha256(payload);
    if !ct_eq_32(&calc_sha, &stored_sha) {
        return Err(VtxError::StorageCorrupt);
    }
    Ok((gen, payload_len))
}

/// Decode a verified `VTXS` snapshot into `ledger` in place, then enforce
/// conservation and SHA-256 audit hash-chain integrity before returning `Ok(generation)`.
pub fn decode_snapshot_into(data: &[u8], ledger: &mut VtxLedger) -> Result<u64, VtxError> {
    let (gen, payload_len) = validate_snapshot_header(data)?;
    let payload = &data[SNAP_HEADER_SIZE..SNAP_HEADER_SIZE + payload_len];
    ledger.reset_in_place();

    let res = (|| -> Result<(), VtxError> {
        let mut r = Reader::new(payload);
        ledger.bootstrapped = r.read_u8()? != 0;
        ledger.journal_truncated = r.read_u8()? != 0;
        let _ = r.read_u16()?;
        ledger.next_account_id = r.read_u64()?;
        ledger.next_asset_id = r.read_u32()?;
        ledger.next_tx_id = r.read_u64()?;
        ledger.idem_write_cursor = r.read_u32()? as usize;
        ledger.last_audit_seq = r.read_u64()?;
        ledger.last_audit_hash.copy_from_slice(r.read_exact(32)?);

        // Accounts
        let acct_count = r.read_u32()? as usize;
        if acct_count > MAX_ACCOUNTS {
            return Err(VtxError::StorageCorrupt);
        }
        for i in 0..acct_count {
            let mut a = Account::empty();
            a.used = true;
            a.account_id = r.read_u64()?;
            a.code_len = r.read_u8()?;
            if (a.code_len as usize) > VTX_MAX_CODE_LEN {
                return Err(VtxError::StorageCorrupt);
            }
            a.code.copy_from_slice(r.read_exact(VTX_MAX_CODE_LEN)?);
            a.role = AccountRole::from_u8(r.read_u8()?).ok_or(VtxError::StorageCorrupt)?;
            a.active = r.read_u8()? != 0;
            a.permissions = r.read_u32()?;
            a.created_ms = r.read_u64()?;
            a.auth_verifier.copy_from_slice(r.read_exact(32)?);
            a.identity_fingerprint.copy_from_slice(r.read_exact(32)?);
            ledger.accounts[i] = a;
        }

        // Assets
        let asset_count = r.read_u32()? as usize;
        if asset_count > MAX_ASSETS {
            return Err(VtxError::StorageCorrupt);
        }
        for i in 0..asset_count {
            let mut a = AssetDef::empty();
            a.used = true;
            a.asset_id = r.read_u32()?;
            a.symbol_len = r.read_u8()?;
            if (a.symbol_len as usize) > VTX_MAX_SYMBOL_LEN {
                return Err(VtxError::StorageCorrupt);
            }
            a.symbol.copy_from_slice(r.read_exact(VTX_MAX_SYMBOL_LEN)?);
            a.unit_len = r.read_u8()?;
            if (a.unit_len as usize) > VTX_MAX_UNIT_LEN {
                return Err(VtxError::StorageCorrupt);
            }
            a.unit.copy_from_slice(r.read_exact(VTX_MAX_UNIT_LEN)?);
            a.flags = r.read_u32()?;
            a.active = r.read_u8()? != 0;
            a.max_supply = r.read_u64()?;
            a.total_minted = r.read_u64()?;
            a.total_burned = r.read_u64()?;
            a.total_consumed = r.read_u64()?;
            a.circulating_supply = r.read_u64()?;
            a.created_ms = r.read_u64()?;
            ledger.assets[i] = a;
        }

        // Wallets
        let wallet_count = r.read_u32()? as usize;
        if wallet_count > MAX_WALLETS {
            return Err(VtxError::StorageCorrupt);
        }
        for i in 0..wallet_count {
            ledger.wallets[i] = Wallet {
                used: true,
                account_id: r.read_u64()?,
                asset_id: r.read_u32()?,
                available: r.read_u64()?,
                frozen: r.read_u64()?,
            };
        }

        // Idempotency
        let idem_count = r.read_u32()? as usize;
        if idem_count > MAX_IDEMPOTENCY {
            return Err(VtxError::StorageCorrupt);
        }
        for i in 0..idem_count {
            let mut ie = IdempotencyEntry::empty();
            ie.used = true;
            ie.actor_account_id = r.read_u64()?;
            ie.kind = TxKind::from_u8(r.read_u8()?).ok_or(VtxError::StorageCorrupt)?;
            ie.key_hash.copy_from_slice(r.read_exact(32)?);
            ie.request_digest.copy_from_slice(r.read_exact(32)?);
            ie.tx_id = r.read_u64()?;
            ie.audit_seq = r.read_u64()?;
            ledger.idempotency[i] = ie;
        }

        // Journal
        let j_count = r.read_u32()? as usize;
        if j_count > MAX_JOURNAL {
            return Err(VtxError::StorageCorrupt);
        }
        ledger.journal_count = j_count;
        for i in 0..j_count {
            ledger.journal[i] = JournalTx {
                tx_id: r.read_u64()?,
                kind: TxKind::from_u8(r.read_u8()?).ok_or(VtxError::StorageCorrupt)?,
                asset_id: r.read_u32()?,
                debit_account_id: r.read_u64()?,
                debit_bucket: r.read_u8()?,
                credit_account_id: r.read_u64()?,
                credit_bucket: r.read_u8()?,
                debit_amount: r.read_u64()?,
                credit_amount: r.read_u64()?,
                actor_account_id: r.read_u64()?,
                timestamp_ms: r.read_u64()?,
            };
        }

        // Audit
        let a_count = r.read_u32()? as usize;
        if a_count > MAX_AUDIT {
            return Err(VtxError::StorageCorrupt);
        }
        ledger.audit_count = a_count;
        for i in 0..a_count {
            let mut rec = AuditRecord::empty();
            rec.seq = r.read_u64()?;
            rec.timestamp_ms = r.read_u64()?;
            rec.op = AuditOp::from_u8(r.read_u8()?).ok_or(VtxError::StorageCorrupt)?;
            rec.outcome = AuditOutcome::from_u8(r.read_u8()?).ok_or(VtxError::StorageCorrupt)?;
            rec.actor_account_id = r.read_u64()?;
            rec.from_account_id = r.read_u64()?;
            rec.to_account_id = r.read_u64()?;
            rec.asset_id = r.read_u32()?;
            rec.amount = r.read_u64()?;
            rec.tx_id = r.read_u64()?;
            rec.idem_prefix.copy_from_slice(r.read_exact(16)?);
            rec.prev_hash.copy_from_slice(r.read_exact(32)?);
            rec.record_hash.copy_from_slice(r.read_exact(32)?);
            ledger.audit[i] = rec;
        }

        if r.pos != payload.len() {
            return Err(VtxError::StorageCorrupt);
        }
        ledger.verify_conservation()?;
        ledger.verify_audit_chain()?;
        Ok(())
    })();

    if let Err(e) = res {
        ledger.reset_in_place();
        return Err(e);
    }
    Ok(gen)
}

/// Deterministic WAL command record for crash recovery replay.
/// Never stores raw authentication tokens — only pre-derived 32-byte HMAC-SHA256 verifiers.
#[derive(Clone, Copy, Debug)]
pub struct WalOpRecord {
    pub op_type: u16, // 1=Bootstrap, 2=CreateAccount, 3=RegisterAsset, 4=Mint, 5=Transfer, 6=Freeze, 7=Unfreeze, 8=Consume, 9=Burn
    pub role: u8,
    pub flags: u32,
    pub actor_id: u64,
    pub from_id: u64,
    pub to_id: u64,
    pub asset_id: u32,
    pub amount: u64,
    pub now_ms: u64,
    pub code_len: u8,
    pub code: [u8; VTX_MAX_CODE_LEN],
    pub symbol_len: u8,
    pub symbol: [u8; VTX_MAX_SYMBOL_LEN],
    pub unit_len: u8,
    pub unit: [u8; VTX_MAX_UNIT_LEN],
    pub auth_verifier: [u8; 32],
    pub idem_len: u8,
    pub idem: [u8; VTX_MAX_IDEM_LEN],
}

impl WalOpRecord {
    pub const fn empty(op_type: u16) -> Self {
        Self {
            op_type,
            role: 0,
            flags: 0,
            actor_id: 0,
            from_id: 0,
            to_id: 0,
            asset_id: 0,
            amount: 0,
            now_ms: 0,
            code_len: 0,
            code: [0; VTX_MAX_CODE_LEN],
            symbol_len: 0,
            symbol: [0; VTX_MAX_SYMBOL_LEN],
            unit_len: 0,
            unit: [0; VTX_MAX_UNIT_LEN],
            auth_verifier: [0; 32],
            idem_len: 0,
            idem: [0; VTX_MAX_IDEM_LEN],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalRecoveryStats {
    pub frames_applied: u64,
    pub frames_skipped_already_in_snap: u64,
    pub torn_tail_bytes: usize,
    pub last_seq: u64,
}

/// Encode a single WAL frame with magic + version + seq + payload + trailing CRC32.
pub fn encode_wal_frame(
    seq: u64,
    rec: &WalOpRecord,
    out: &mut [u8],
) -> Result<usize, VtxError> {
    if out.len() < WAL_FRAME_HEADER_SIZE + 4 {
        return Err(VtxError::CapacityExceeded);
    }
    let payload_len = {
        let mut w = Writer::new(&mut out[WAL_FRAME_HEADER_SIZE..]);
        w.write_u8(rec.role)?;
        w.write_u32(rec.flags)?;
        w.write_u64(rec.actor_id)?;
        w.write_u64(rec.from_id)?;
        w.write_u64(rec.to_id)?;
        w.write_u32(rec.asset_id)?;
        w.write_u64(rec.amount)?;
        w.write_u64(rec.now_ms)?;
        w.write_u8(rec.code_len)?;
        w.write_bytes(&rec.code[..(rec.code_len as usize).min(VTX_MAX_CODE_LEN)])?;
        w.write_u8(rec.symbol_len)?;
        w.write_bytes(&rec.symbol[..(rec.symbol_len as usize).min(VTX_MAX_SYMBOL_LEN)])?;
        w.write_u8(rec.unit_len)?;
        w.write_bytes(&rec.unit[..(rec.unit_len as usize).min(VTX_MAX_UNIT_LEN)])?;
        w.write_bytes(&rec.auth_verifier)?;
        w.write_u8(rec.idem_len)?;
        w.write_bytes(&rec.idem[..(rec.idem_len as usize).min(VTX_MAX_IDEM_LEN)])?;
        w.pos
    };

    let end = WAL_FRAME_HEADER_SIZE + payload_len;
    if end + 4 > out.len() {
        return Err(VtxError::CapacityExceeded);
    }
    out[0..4].copy_from_slice(&WAL_MAGIC);
    out[4..6].copy_from_slice(&WAL_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&rec.op_type.to_le_bytes());
    out[8..16].copy_from_slice(&seq.to_le_bytes());
    out[16..20].copy_from_slice(&(payload_len as u32).to_le_bytes());

    let c32 = crc32(&out[0..end]);
    out[end..end + 4].copy_from_slice(&c32.to_le_bytes());
    Ok(end + 4)
}

/// Replay a stream of WAL frames into `ledger`.
/// Any incomplete or CRC-failing tail frame (e.g. crash/power-loss mid-write) is
/// safely discarded and reported via `torn_tail_bytes`.
pub fn decode_wal_stream_into(
    stream: &[u8],
    ledger: &mut VtxLedger,
) -> Result<WalRecoveryStats, VtxError> {
    let mut off = 0usize;
    let mut stats = WalRecoveryStats {
        frames_applied: 0,
        frames_skipped_already_in_snap: 0,
        torn_tail_bytes: 0,
        last_seq: ledger.last_audit_seq,
    };

    while off < stream.len() {
        if stream.len() - off < WAL_FRAME_HEADER_SIZE + 4 {
            stats.torn_tail_bytes = stream.len() - off;
            break;
        }
        let hdr = &stream[off..off + WAL_FRAME_HEADER_SIZE];
        if hdr[0..4] != WAL_MAGIC {
            stats.torn_tail_bytes = stream.len() - off;
            break;
        }
        let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
        let op_type = u16::from_le_bytes([hdr[6], hdr[7]]);
        let seq = u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        let payload_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
        let Some(frame_end) = off
            .checked_add(WAL_FRAME_HEADER_SIZE)
            .and_then(|v| v.checked_add(payload_len))
            .and_then(|v| v.checked_add(4))
        else {
            stats.torn_tail_bytes = stream.len() - off;
            break;
        };
        if ver != WAL_VERSION || frame_end > stream.len() {
            stats.torn_tail_bytes = stream.len() - off;
            break;
        }
        let crc_off = frame_end - 4;
        let stored_crc = u32::from_le_bytes([
            stream[crc_off],
            stream[crc_off + 1],
            stream[crc_off + 2],
            stream[crc_off + 3],
        ]);
        if crc32(&stream[off..crc_off]) != stored_crc {
            stats.torn_tail_bytes = stream.len() - off;
            break;
        }

        // Skip frames already covered by snapshot
        if seq <= ledger.last_audit_seq {
            stats.frames_skipped_already_in_snap += 1;
            off = frame_end;
            continue;
        }

        // Decode payload and replay deterministically
        let mut r = Reader::new(&stream[off + WAL_FRAME_HEADER_SIZE..crc_off]);
        let role_u8 = r.read_u8()?;
        let flags = r.read_u32()?;
        let actor_id = r.read_u64()?;
        let from_id = r.read_u64()?;
        let to_id = r.read_u64()?;
        let asset_id = r.read_u32()?;
        let amount = r.read_u64()?;
        let now_ms = r.read_u64()?;
        let code_len = r.read_u8()? as usize;
        let code = r.read_exact(code_len)?;
        let sym_len = r.read_u8()? as usize;
        let symbol = r.read_exact(sym_len)?;
        let unit_len = r.read_u8()? as usize;
        let unit = r.read_exact(unit_len)?;
        let mut verifier = [0u8; 32];
        verifier.copy_from_slice(r.read_exact(32)?);
        let idem_len = r.read_u8()? as usize;
        let idem = r.read_exact(idem_len)?;

        match op_type {
            1 => {
                let _ = ledger.bootstrap_genesis_with_verifier(code, verifier, now_ms)?;
            }
            2 => {
                let role = AccountRole::from_u8(role_u8).ok_or(VtxError::StorageCorrupt)?;
                let _ = ledger.create_account_with_verifier(actor_id, code, role, verifier, now_ms);
            }
            3 => {
                let _ = ledger.register_asset(actor_id, symbol, unit, amount, flags, now_ms);
            }
            4 => {
                let _ = ledger.mint(actor_id, to_id, asset_id, amount, idem, now_ms);
            }
            5 => {
                let _ = ledger.transfer(actor_id, from_id, to_id, asset_id, amount, idem, now_ms);
            }
            6 => {
                let _ = ledger.freeze(actor_id, from_id, asset_id, amount, idem, now_ms);
            }
            7 => {
                let _ = ledger.unfreeze(actor_id, from_id, asset_id, amount, idem, now_ms);
            }
            8 => {
                let _ = ledger.consume(actor_id, from_id, asset_id, amount, idem, now_ms);
            }
            9 => {
                let _ = ledger.burn(actor_id, from_id, asset_id, amount, idem, now_ms);
            }
            _ => return Err(VtxError::StorageCorrupt),
        }

        stats.frames_applied += 1;
        stats.last_seq = ledger.last_audit_seq;
        off = frame_end;
    }

    ledger.verify_conservation()?;
    ledger.verify_audit_chain()?;
    Ok(stats)
}
