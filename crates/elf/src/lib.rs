#![cfg_attr(not(test), no_std)]

//! Strict ELF64 AArch64 executable parser & validator (Life 0.0.3 + Horizon 0.3.0).
//! Supports both contiguous slice parsing and scattered 4 KiB page parsing without
//! requiring contiguous PMM allocations for large ELF64 binaries.

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const EM_AARCH64: u16 = 183;
pub const PT_LOAD: u32 = 1;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// Allowed user virtual address window (must stay strictly below device MMIO 0x0800_0000
/// or in the upper user window 0x1000_0000..0x3FFF_0000; page 0 is reserved null guard).
pub const USER_VA_MIN: u64 = 0x0000_0000_0001_0000;
pub const USER_VA_LOW_MAX: u64 = 0x0000_0000_07FF_0000;
pub const USER_VA_HIGH_MIN: u64 = 0x0000_0000_1000_0000;
pub const USER_VA_HIGH_MAX: u64 = 0x0000_0000_3FFF_0000;

pub const MAX_LOAD_SEGMENTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    TooSmall,
    BadMagic,
    UnsupportedClass,
    UnsupportedEndian,
    UnsupportedType,
    UnsupportedMachine,
    BadProgramHeaderTable,
    TooManyLoadSegments,
    NoLoadSegments,
    SegmentOutOfBounds,
    SegmentFileszGtMemsz,
    SegmentVaInvalid,
    WritableAndExecutable,
    OverlappingSegments,
    EntryOutOfLoadedSegments,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

impl LoadSegment {
    pub const fn empty() -> Self {
        Self {
            vaddr: 0,
            offset: 0,
            filesz: 0,
            memsz: 0,
            flags: 0,
        }
    }

    pub fn is_readable(&self) -> bool {
        (self.flags & PF_R) != 0
    }
    pub fn is_writable(&self) -> bool {
        (self.flags & PF_W) != 0
    }
    pub fn is_executable(&self) -> bool {
        (self.flags & PF_X) != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedElf {
    pub entry: u64,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    pub num_segments: usize,
}

impl ParsedElf {
    pub fn segments(&self) -> &[LoadSegment] {
        &self.segments[..self.num_segments]
    }
}

/// Abstract byte reader over contiguous memory or scattered 4 KiB physical pages.
pub trait ElfSource {
    fn total_len(&self) -> usize;
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> bool;
}

impl ElfSource for [u8] {
    fn total_len(&self) -> usize {
        self.len()
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len() {
            return false;
        }
        dst.copy_from_slice(&self[offset..end]);
        true
    }
}

/// Scattered 4 KiB physical-page source (used to load ELF64 directly from V-SHM pages).
pub struct PageListSource<'a> {
    pub pages: &'a [usize],
    pub len: usize,
}

impl<'a> ElfSource for PageListSource<'a> {
    fn total_len(&self) -> usize {
        self.len
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        let mut copied = 0usize;
        while copied < dst.len() {
            let cur = offset + copied;
            let pidx = cur >> 12;
            let poff = cur & 0xfff;
            if pidx >= self.pages.len() || self.pages[pidx] == 0 {
                return false;
            }
            let chunk = (dst.len() - copied).min(4096 - poff);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (self.pages[pidx] + poff) as *const u8,
                    dst.as_mut_ptr().add(copied),
                    chunk,
                );
            }
            copied += chunk;
        }
        true
    }
}

pub fn is_valid_user_range(start: u64, end: u64) -> bool {
    if end <= start {
        return false;
    }
    let in_low = start >= USER_VA_MIN && end <= USER_VA_LOW_MAX;
    let in_high = start >= USER_VA_HIGH_MIN && end <= USER_VA_HIGH_MAX;
    in_low || in_high
}

#[inline]
fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

pub fn parse_elf64(bytes: &[u8]) -> Result<ParsedElf, ElfError> {
    parse_elf64_source(bytes)
}

pub fn parse_elf64_source<S: ElfSource + ?Sized>(src: &S) -> Result<ParsedElf, ElfError> {
    let total_len = src.total_len();
    if total_len < 64 {
        return Err(ElfError::TooSmall);
    }
    let mut ehdr = [0u8; 64];
    if !src.read_bytes(0, &mut ehdr) {
        return Err(ElfError::TooSmall);
    }
    if ehdr[0..4] != ELF_MAGIC {
        return Err(ElfError::BadMagic);
    }
    if ehdr[4] != ELFCLASS64 {
        return Err(ElfError::UnsupportedClass);
    }
    if ehdr[5] != ELFDATA2LSB {
        return Err(ElfError::UnsupportedEndian);
    }
    let e_type = read_u16(&ehdr, 16);
    if e_type != ET_EXEC {
        return Err(ElfError::UnsupportedType);
    }
    let e_machine = read_u16(&ehdr, 18);
    if e_machine != EM_AARCH64 {
        return Err(ElfError::UnsupportedMachine);
    }
    let e_entry = read_u64(&ehdr, 24);
    let e_phoff = read_u64(&ehdr, 32) as usize;
    let e_phentsize = read_u16(&ehdr, 54) as usize;
    let e_phnum = read_u16(&ehdr, 56) as usize;

    if e_phentsize < 56 || e_phnum == 0 || e_phnum > 64 {
        return Err(ElfError::BadProgramHeaderTable);
    }
    let ph_end = e_phoff
        .checked_add(
            e_phentsize
                .checked_mul(e_phnum)
                .ok_or(ElfError::BadProgramHeaderTable)?,
        )
        .ok_or(ElfError::BadProgramHeaderTable)?;
    if ph_end > total_len {
        return Err(ElfError::BadProgramHeaderTable);
    }

    let mut segments = [LoadSegment::empty(); MAX_LOAD_SEGMENTS];
    let mut page_ranges = [(0u64, 0u64); MAX_LOAD_SEGMENTS];
    let mut num_segments = 0usize;
    let mut entry_valid = false;
    let mut phdr = [0u8; 56];

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if !src.read_bytes(off, &mut phdr) {
            return Err(ElfError::BadProgramHeaderTable);
        }
        let p_type = read_u32(&phdr, 0);
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32(&phdr, 4);
        let p_offset = read_u64(&phdr, 8);
        let p_vaddr = read_u64(&phdr, 16);
        let p_filesz = read_u64(&phdr, 32);
        let p_memsz = read_u64(&phdr, 40);

        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz {
            return Err(ElfError::SegmentFileszGtMemsz);
        }
        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if file_end > total_len as u64 {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let va_start = p_vaddr & !0xfff;
        let va_end_raw = p_vaddr
            .checked_add(p_memsz)
            .ok_or(ElfError::SegmentVaInvalid)?;
        let va_end = va_end_raw
            .checked_add(0xfff)
            .ok_or(ElfError::SegmentVaInvalid)?
            & !0xfff;
        if !is_valid_user_range(va_start, va_end) {
            return Err(ElfError::SegmentVaInvalid);
        }
        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            return Err(ElfError::WritableAndExecutable);
        }
        for j in 0..num_segments {
            let (s0, e0) = page_ranges[j];
            if va_start < e0 && s0 < va_end {
                return Err(ElfError::OverlappingSegments);
            }
        }
        if num_segments >= MAX_LOAD_SEGMENTS {
            return Err(ElfError::TooManyLoadSegments);
        }
        segments[num_segments] = LoadSegment {
            vaddr: p_vaddr,
            offset: p_offset,
            filesz: p_filesz,
            memsz: p_memsz,
            flags: p_flags,
        };
        page_ranges[num_segments] = (va_start, va_end);
        num_segments += 1;

        if e_entry >= p_vaddr && e_entry < va_end_raw && (p_flags & PF_X) != 0 {
            entry_valid = true;
        }
    }

    if num_segments == 0 {
        return Err(ElfError::NoLoadSegments);
    }
    if !entry_valid {
        return Err(ElfError::EntryOutOfLoadedSegments);
    }

    Ok(ParsedElf {
        entry: e_entry,
        segments,
        num_segments,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf(entry: u64, vaddr: u64, flags: u32) -> [u8; 256] {
        let mut buf = [0u8; 256];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());

        buf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[68..72].copy_from_slice(&flags.to_le_bytes());
        buf[72..80].copy_from_slice(&128u64.to_le_bytes());
        buf[80..88].copy_from_slice(&vaddr.to_le_bytes());
        buf[88..96].copy_from_slice(&vaddr.to_le_bytes());
        buf[96..104].copy_from_slice(&16u64.to_le_bytes());
        buf[104..112].copy_from_slice(&16u64.to_le_bytes());
        buf[112..120].copy_from_slice(&4096u64.to_le_bytes());
        buf
    }

    #[test]
    fn valid_rx_elf_parses() {
        let img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        let parsed = parse_elf64(&img).expect("valid ELF");
        assert_eq!(parsed.entry, 0x0040_0000);
        assert_eq!(parsed.num_segments, 1);
        assert!(parsed.segments()[0].is_executable());
        assert!(!parsed.segments()[0].is_writable());
    }

    #[test]
    fn rejects_wx_segment() {
        let img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_W | PF_X);
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::WritableAndExecutable);
    }

    #[test]
    fn rejects_kernel_va_segment() {
        let img = build_minimal_elf(0x4000_0000, 0x4000_0000, PF_R | PF_X);
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::SegmentVaInvalid);
    }

    #[test]
    fn rejects_device_va_segment() {
        let img = build_minimal_elf(0x0900_0000, 0x0900_0000, PF_R | PF_X);
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::SegmentVaInvalid);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        img[0] = 0;
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::BadMagic);
    }

    #[test]
    fn rejects_wrong_arch_x86_64() {
        let mut img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::UnsupportedMachine);
    }

    #[test]
    fn rejects_truncated_segment_and_filesz_gt_memsz() {
        let mut img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        img[96..104].copy_from_slice(&4096u64.to_le_bytes());
        img[104..112].copy_from_slice(&4096u64.to_le_bytes());
        assert_eq!(parse_elf64(&img).unwrap_err(), ElfError::SegmentOutOfBounds);

        let mut img2 = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        img2[96..104].copy_from_slice(&32u64.to_le_bytes());
        img2[104..112].copy_from_slice(&16u64.to_le_bytes());
        assert_eq!(parse_elf64(&img2).unwrap_err(), ElfError::SegmentFileszGtMemsz);
    }

    #[test]
    fn rejects_overlapping_segments() {
        let mut buf = [0u8; 320];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        buf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[68..72].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        buf[72..80].copy_from_slice(&200u64.to_le_bytes());
        buf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        buf[96..104].copy_from_slice(&16u64.to_le_bytes());
        buf[104..112].copy_from_slice(&16u64.to_le_bytes());

        let off = 64 + 56;
        buf[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&200u64.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&0x0040_0100u64.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&16u64.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&16u64.to_le_bytes());

        assert_eq!(parse_elf64(&buf).unwrap_err(), ElfError::OverlappingSegments);
    }

    #[test]
    fn rejects_entry_outside_exec_segment() {
        let img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_W);
        assert_eq!(
            parse_elf64(&img).unwrap_err(),
            ElfError::EntryOutOfLoadedSegments
        );
    }

    #[test]
    fn rejects_filesz_gt_memsz() {
        let mut img = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        img[96..104].copy_from_slice(&32u64.to_le_bytes());
        assert_eq!(
            parse_elf64(&img).unwrap_err(),
            ElfError::SegmentFileszGtMemsz
        );
    }

    #[test]
    fn fuzz_50000_adversarial_inputs_no_panic_strict_invariants() {
        let base = build_minimal_elf(0x0040_0000, 0x0040_0000, PF_R | PF_X);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let next_rng = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        let mut accepted = 0usize;
        for iter in 0..50_000usize {
            let mut buf = base;
            let len = match iter % 5 {
                0 => (next_rng(&mut state) as usize) % 256,
                _ => 256,
            };
            let mutations = 1 + ((next_rng(&mut state) as usize) % 8);
            for _ in 0..mutations {
                let idx = (next_rng(&mut state) as usize) % 256;
                let val = (next_rng(&mut state) & 0xff) as u8;
                buf[idx] = val;
            }
            if let Ok(parsed) = parse_elf64(&buf[..len]) {
                accepted += 1;
                assert!(parsed.num_segments >= 1 && parsed.num_segments <= MAX_LOAD_SEGMENTS);
                let mut entry_ok = false;
                let segs = parsed.segments();
                for (i, seg) in segs.iter().enumerate() {
                    assert!(!(seg.is_writable() && seg.is_executable()), "W^X violated");
                    assert!(seg.filesz <= seg.memsz);
                    let end = seg.vaddr.checked_add(seg.memsz).unwrap();
                    let s0 = seg.vaddr & !0xfff;
                    let e0 = end.checked_add(0xfff).unwrap() & !0xfff;
                    assert!(is_valid_user_range(s0, e0));
                    for other in &segs[..i] {
                        let os = other.vaddr & !0xfff;
                        let oe = other.vaddr.checked_add(other.memsz).unwrap().checked_add(0xfff).unwrap() & !0xfff;
                        assert!(!(s0 < oe && os < e0), "overlapping segments accepted");
                    }
                    if parsed.entry >= seg.vaddr && parsed.entry < end && seg.is_executable() {
                        entry_ok = true;
                    }
                }
                assert!(entry_ok, "entry outside executable segment");
            }
        }
        assert!(accepted > 0);
    }
}
