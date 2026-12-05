//! Undo files belong to the one serial package service. Publish the journal only
//! after complete, verified backups exist. A reboot with a live journal undoes
//! the transaction before the package service handles its next request.
use super::*;

const JOURNAL: &str = "/data/apps/.vpk_txn";
const COUNT: usize = 7;
const JOURNAL_SIZE: usize = 32 + COUNT * 8;

struct Undo {
    id: String,
    existed: u8,
    had_directory: bool,
    files: [(u32, u32); COUNT], // original length and VFS CRC32
}

fn target(id: &str, i: usize) -> String {
    match i {
        0..=4 => format!(
            "/data/app/{}/{}",
            id,
            ["cur.elf", "res.bin", "prv.elf", "prs.bin", "old.rec"][i]
        ),
        5 => String::from(REG_PATH),
        _ => format!("/data/ad/{}.dat", id),
    }
}

fn backup(i: usize) -> String {
    format!("/data/apps/.vpk_undo{}", i)
}

pub(super) fn remove(ep: u32, path: &str) -> Result<(), i64> {
    match vfs_unlink(ep, path) {
        E_OK | E_NOTFOUND => Ok(()),
        e => Err(e),
    }
}

pub(super) fn remove_empty_directory(ep: u32, id: &str) -> Result<(), i64> {
    let dir = format!("/data/app/{}", id);
    match vfs_listdir(ep, &dir, 0, &mut [0; 40]) {
        Ok(_) => Ok(()), // Keep files outside the package manifest.
        Err(E_NOTFOUND) => remove(ep, &dir),
        Err(e) => Err(e),
    }
}

pub(super) fn write(ep: u32, path: &str, data: &[u8]) -> Result<(), i64> {
    match vfs_create(ep, path) {
        E_OK | E_EXISTS => (),
        e => return Err(e),
    }
    let rc = vfs_write_file(ep, path, data);
    if rc < 0 {
        Err(rc)
    } else if rc as usize != data.len() {
        Err(E_IO)
    } else {
        Ok(())
    }
}

fn sync(ep: u32) -> Result<(), i64> {
    let rc = vfs_sync(ep);
    if rc == E_OK {
        Ok(())
    } else {
        Err(rc)
    }
}

fn fingerprint(ep: u32, path: &str) -> Result<Option<(u32, u32)>, i64> {
    match vfs_stat(ep, path) {
        Ok((len, _, crc)) => Ok(Some((len, crc))),
        Err(E_NOTFOUND) => Ok(None),
        Err(e) => Err(e),
    }
}

fn clean_scratch(ep: u32) {
    for i in 0..COUNT {
        let _ = remove(ep, &backup(i));
    }
}

impl Undo {
    fn encode(&self) -> [u8; JOURNAL_SIZE] {
        let mut b = [0; JOURNAL_SIZE];
        b[..4].copy_from_slice(b"VPU2");
        b[4] = self.id.len() as u8;
        b[5] = self.existed;
        b[6] = u8::from(self.had_directory);
        b[8..8 + self.id.len()].copy_from_slice(self.id.as_bytes());
        for (i, (len, crc)) in self.files.iter().enumerate() {
            let n = 32 + i * 8;
            b[n..n + 4].copy_from_slice(&len.to_le_bytes());
            b[n + 4..n + 8].copy_from_slice(&crc.to_le_bytes());
        }
        b
    }

    fn decode(b: &[u8]) -> Result<Self, i64> {
        if b.len() != JOURNAL_SIZE || &b[..4] != b"VPU2" || b[4] > 18 || b[6] > 1 {
            return Err(E_IO);
        }
        let id = core::str::from_utf8(&b[8..8 + usize::from(b[4])]).map_err(|_| E_IO)?;
        if !valid_app_id(id) {
            return Err(E_IO);
        }
        let mut files = [(0, 0); COUNT];
        for (i, f) in files.iter_mut().enumerate() {
            let n = 32 + i * 8;
            *f = (
                u32::from_le_bytes(b[n..n + 4].try_into().unwrap()),
                u32::from_le_bytes(b[n + 4..n + 8].try_into().unwrap()),
            );
        }
        Ok(Self {
            id: String::from(id),
            existed: b[5],
            had_directory: b[6] != 0,
            files,
        })
    }

    fn restore(&self, ep: u32) -> Result<(), i64> {
        // First remove only files created by the failed operation. This also
        // releases blocks when the operation stopped on a full disk.
        for i in 0..COUNT {
            if self.existed & (1 << i) == 0 {
                remove(ep, &target(&self.id, i))?;
            }
        }
        if self.had_directory {
            match vfs_mkdir(ep, &format!("/data/app/{}", self.id)) {
                E_OK | E_EXISTS => (),
                e => return Err(e),
            }
        } else {
            remove_empty_directory(ep, &self.id)?;
        }
        for i in 0..COUNT {
            // Existing user data was never written by a transaction.
            if i == COUNT - 1 || self.existed & (1 << i) == 0 {
                continue;
            }
            let path = target(&self.id, i);
            if fingerprint(ep, &path)? == Some(self.files[i]) {
                continue;
            }
            let back = backup(i);
            if fingerprint(ep, &back)? != Some(self.files[i]) {
                return Err(E_IO);
            }
            let data = read_vfs_all(ep, &back)?;
            if crc32(&data) != self.files[i].1 || data.len() != self.files[i].0 as usize {
                return Err(E_IO);
            }
            match write(ep, &path, &data) {
                Err(E_NOSPC) => {
                    // The original is safely journaled. Release the incomplete
                    // generation's extent and retry; a later reboot can retry too.
                    remove(ep, &path)?;
                    write(ep, &path, &data)?;
                }
                r => r?,
            }
        }
        finish(ep)
    }
}

pub(super) fn prepare(ep: u32, id: &str) -> Result<(), i64> {
    if !valid_app_id(id) {
        return Err(E_INVAL);
    }
    if fingerprint(ep, JOURNAL)?.is_some() {
        return Err(E_BUSY);
    }
    let mut undo = Undo {
        id: String::from(id),
        existed: 0,
        had_directory: match vfs_stat(ep, &format!("/data/app/{}", id)) {
            Ok((_, flags, _)) if flags & VFS_FLAG_DIR != 0 => true,
            Ok(_) => return Err(E_INVAL),
            Err(E_NOTFOUND) => false,
            Err(e) => return Err(e),
        },
        files: [(0, 0); COUNT],
    };
    let stage = (|| {
        for i in 0..COUNT {
            let path = target(id, i);
            if let Some(pair) = fingerprint(ep, &path)? {
                undo.existed |= 1 << i;
                undo.files[i] = pair;
                if i == COUNT - 1 {
                    continue;
                } // Never overwrite existing app data.
                let data = read_vfs_all(ep, &path)?;
                if data.len() != pair.0 as usize || crc32(&data) != pair.1 {
                    return Err(E_IO);
                }
                write(ep, &backup(i), &data)?;
            }
        }
        sync(ep)?;
        write(ep, JOURNAL, &undo.encode())?;
        sync(ep)
    })();
    if stage.is_err() && matches!(fingerprint(ep, JOURNAL), Ok(None) | Ok(Some((0, _)))) {
        // vfs_write_file may have created an empty inode before its write failed.
        if remove(ep, JOURNAL).is_ok() {
            clean_scratch(ep);
        }
    }
    stage
}

pub(super) fn finish(ep: u32) -> Result<(), i64> {
    sync(ep)?;
    let rc = vfs_unlink(ep, JOURNAL);
    if rc != E_OK {
        return Err(rc);
    }
    clean_scratch(ep); // Stale scratch cannot publish a transaction.
    Ok(())
}

pub(super) fn recover(ep: u32) -> Result<(), i64> {
    match fingerprint(ep, JOURNAL)? {
        None => {
            clean_scratch(ep);
            Ok(())
        }
        Some((0, _)) => {
            remove(ep, JOURNAL)?;
            clean_scratch(ep);
            Ok(())
        }
        Some(_) => Undo::decode(&read_vfs_all(ep, JOURNAL)?)?.restore(ep),
    }
}
