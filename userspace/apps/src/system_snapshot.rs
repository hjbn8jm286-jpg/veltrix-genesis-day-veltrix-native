//! Version 1 config and package-registry snapshot shared by the shell and installer.
use libveltrix::sdk::vpermission::read_buffer;
use libveltrix::*;

pub const PATH: &str = "/data/backup/sys_snapshot.vdb";
pub const CONF: &str = "/data/etc/horizon.conf";
const REG: &str = "/data/apps/reg.bin";
const CAPACITY: usize = 4096;
const HEADER: usize = 20;

fn read_complete(ep: u32, path: &str, out: &mut [u8]) -> Result<usize, i64> {
    let (fd, size, _) = vfs_open(ep, path)?;
    let result = (|| {
        let len = size as usize;
        if len > out.len() {
            return Err(E_NOSPC);
        }
        if len == 0 {
            return Ok(0);
        }
        let shm = shm_create(CAPACITY);
        if shm <= 0 {
            return Err(E_NOMEM);
        }
        let cap = shm as u32;
        let result = match vfs_read_shm(ep, fd, size, cap) {
            Ok(n) if n == size && read_buffer(cap, &mut out[..len]) == E_OK => Ok(len),
            Ok(_) => Err(E_IO),
            Err(e) => Err(e),
        };
        let _ = cap_close(cap);
        result
    })();
    let _ = vfs_close(ep, fd);
    result
}

fn write_complete(ep: u32, path: &str, data: &[u8]) -> Result<(), i64> {
    let count = vfs_write_file(ep, path, data);
    if count < 0 {
        return Err(count);
    }
    if count as usize != data.len() {
        return Err(E_IO);
    }
    Ok(())
}

fn make_dir(ep: u32, path: &str) -> Result<(), i64> {
    match vfs_mkdir(ep, path) {
        E_OK | E_EXISTS => Ok(()),
        e => Err(e),
    }
}

fn sync(ep: u32) -> Result<(), i64> {
    match vfs_sync(ep) {
        E_OK => Ok(()),
        e => Err(e),
    }
}

pub fn save(ep: u32) -> Result<(), i64> {
    let mut bytes = [0; CAPACITY];
    bytes[..4].copy_from_slice(b"VSBK");
    bytes[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut end = HEADER;
    for (field, path) in [(8, CONF), (12, REG)] {
        let count = match read_complete(ep, path, &mut bytes[end..]) {
            Ok(n) => n,
            Err(E_NOTFOUND) => 0,
            Err(e) => return Err(e),
        };
        bytes[field..field + 4].copy_from_slice(&(count as u32).to_le_bytes());
        end += count;
    }
    let checksum = crc32(&bytes[..16]) ^ crc32(&bytes[HEADER..end]);
    bytes[16..HEADER].copy_from_slice(&checksum.to_le_bytes());
    make_dir(ep, "/data/backup")?;
    // VFS allocates the replacement extent before publishing its inode.
    write_complete(ep, PATH, &bytes[..end])?;
    sync(ep)
}

fn load(ep: u32, bytes: &mut [u8; CAPACITY]) -> Result<(usize, usize), i64> {
    let end = read_complete(ep, PATH, bytes)?;
    if end < HEADER || &bytes[..4] != b"VSBK" {
        return Err(E_INVAL);
    }
    let field = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    let config_end = HEADER.checked_add(field(8) as usize).ok_or(E_INVAL)?;
    if field(4) != 1 || config_end.checked_add(field(12) as usize) != Some(end) {
        return Err(E_INVAL);
    }
    if field(16) != (crc32(&bytes[..16]) ^ crc32(&bytes[HEADER..end])) {
        return Err(E_IO);
    }
    Ok((config_end, end))
}

pub fn verify(ep: u32) -> Result<usize, i64> {
    load(ep, &mut [0; CAPACITY]).map(|(_, end)| end)
}

pub fn restore(ep: u32) -> Result<(), i64> {
    let mut bytes = [0; CAPACITY];
    let (config_end, end) = load(ep, &mut bytes)?;
    make_dir(ep, "/data/etc")?;
    make_dir(ep, "/data/apps")?;
    // V1 zero-length entries are absent from the snapshot.
    for (path, data) in [
        (CONF, &bytes[HEADER..config_end]),
        (REG, &bytes[config_end..end]),
    ] {
        if !data.is_empty() {
            write_complete(ep, path, data)?;
        }
    }
    sync(ep)
}
