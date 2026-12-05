#![allow(dead_code)]

//! Anti-aliased UTF-8 / CJK Font Engine (`VFN1`) for Veltrix Native OS (`v_desktop` & EL0 apps).
//! Binary format `VFN1`:
//!   [0..4]   magic = "VFN1"
//!   [4..6]   version = 1 (u16 LE)
//!   [6..8]   line_height (u16 LE)
//!   [8..12]  glyph_count (u32 LE)
//!   [12..16] reserved
//!   [16 .. 16 + glyph_count * 16] sorted GlyphRecord:
//!     codepoint: u32, w: u8, h: u8, xoff: i8, yoff: i8, adv: u8, pad: [u8;3], data_off: u32
//!   [16 + glyph_count * 16 ..] packed 4-bit-per-pixel alpha rows.

use crate::gfx::{blend_rgb, glyph_8x16, Canvas};
use crate::*;

#[derive(Clone, Copy)]
pub struct VfnGlyph {
    pub codepoint: u32,
    pub w: u8,
    pub h: u8,
    pub xoff: i8,
    pub yoff: i8,
    pub adv: u8,
    pub data_off: u32,
}

#[derive(Clone, Copy)]
pub struct VfnFont<'a> {
    pub bytes: &'a [u8],
    pub line_height: i32,
    pub glyph_count: usize,
    pub data_base: usize,
}

impl<'a> VfnFont<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 16 || &bytes[0..4] != b"VFN1" {
            return None;
        }
        let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        if ver != 1 {
            return None;
        }
        let line_height = u16::from_le_bytes([bytes[6], bytes[7]]) as i32;
        let glyph_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let index_bytes = glyph_count.checked_mul(16)?;
        let data_base = 16usize.checked_add(index_bytes)?;
        if data_base > bytes.len() {
            return None;
        }
        Some(Self {
            bytes,
            line_height: line_height.clamp(12, 32),
            glyph_count,
            data_base,
        })
    }

    pub fn lookup(&self, cp: u32) -> Option<VfnGlyph> {
        let mut lo = 0usize;
        let mut hi = self.glyph_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = 16 + mid * 16;
            let mid_cp = u32::from_le_bytes([
                self.bytes[off],
                self.bytes[off + 1],
                self.bytes[off + 2],
                self.bytes[off + 3],
            ]);
            if mid_cp < cp {
                lo = mid + 1;
            } else if mid_cp > cp {
                hi = mid;
            } else {
                let w = self.bytes[off + 4];
                let h = self.bytes[off + 5];
                let xoff = self.bytes[off + 6] as i8;
                let yoff = self.bytes[off + 7] as i8;
                let adv = self.bytes[off + 8];
                let data_off = u32::from_le_bytes([
                    self.bytes[off + 12],
                    self.bytes[off + 13],
                    self.bytes[off + 14],
                    self.bytes[off + 15],
                ]);
                return Some(VfnGlyph {
                    codepoint: cp,
                    w,
                    h,
                    xoff,
                    yoff,
                    adv,
                    data_off,
                });
            }
        }
        None
    }

    pub fn char_advance(&self, ch: char) -> i32 {
        if let Some(g) = self.lookup(ch as u32) {
            g.adv as i32
        } else if (ch as u32) < 0x80 {
            8
        } else {
            16
        }
    }

    pub fn measure_str(&self, s: &str) -> i32 {
        let mut w = 0i32;
        for ch in s.chars() {
            w += self.char_advance(ch);
        }
        w
    }

    pub fn draw_glyph_clipped(
        &self,
        c: &mut Canvas<'_>,
        x: i32,
        y: i32,
        ch: char,
        rgb: u32,
        clip_x0: i32,
        clip_y0: i32,
        clip_x1: i32,
        clip_y1: i32,
    ) -> i32 {
        let Some(g) = self.lookup(ch as u32) else {
            let cp = ch as u32;
            if cp >= 0x20 && cp < 0x7f {
                if x >= clip_x0 && x + 8 <= clip_x1 && y >= clip_y0 && y + 16 <= clip_y1 {
                    c.draw_char(x, y, cp as u8, rgb, 1);
                }
                return 8;
            }
            // Crisp fallback box for unknown non-ASCII codepoint
            let gx = x + 2;
            let gy = y + 3;
            if gx >= clip_x0 && gx + 10 <= clip_x1 && gy >= clip_y0 && gy + 12 <= clip_y1 {
                c.stroke_rect(gx, gy, 10, 12, 1, rgb);
            }
            return 14;
        };

        let gw = g.w as usize;
        let gh = g.h as usize;
        if gw == 0 || gh == 0 {
            return g.adv as i32;
        }
        let npix = gw * gh;
        let packed_len = (npix + 1) / 2;
        let start = g.data_off as usize;
        if start < self.data_base || start.saturating_add(packed_len) > self.bytes.len() {
            return g.adv as i32;
        }
        let pix = &self.bytes[start..start + packed_len];

        let gx0 = x + (g.xoff as i32);
        let gy0 = y + (g.yoff as i32);
        let x0 = clip_x0.max(0);
        let y0 = clip_y0.max(0);
        let x1 = clip_x1.min(c.width);
        let y1 = clip_y1.min(c.height);

        for row in 0..gh {
            let py = gy0 + (row as i32);
            if py < y0 || py >= y1 {
                continue;
            }
            let dst_row = (py as usize) * (c.stride as usize);
            for col in 0..gw {
                let px = gx0 + (col as i32);
                if px < x0 || px >= x1 {
                    continue;
                }
                let p_idx = row * gw + col;
                let byte = pix[p_idx >> 1];
                let q = if (p_idx & 1) == 0 { byte >> 4 } else { byte & 0x0f };
                if q == 0 {
                    continue;
                }
                let idx = dst_row + (px as usize);
                if idx < c.buf.len() {
                    let alpha = q * 17; // 0..15 -> 0..255
                    c.buf[idx] = if alpha == 255 {
                        crate::gfx::pack_rgb(c.fmt, rgb)
                    } else {
                        blend_rgb(c.buf[idx], rgb, alpha, c.fmt)
                    };
                }
            }
        }
        g.adv as i32
    }

    pub fn draw_str_clipped(
        &self,
        c: &mut Canvas<'_>,
        mut x: i32,
        y: i32,
        s: &str,
        rgb: u32,
        clip_x0: i32,
        clip_y0: i32,
        clip_x1: i32,
        clip_y1: i32,
    ) -> i32 {
        for ch in s.chars() {
            if ch == '\n' || ch == '\r' {
                break;
            }
            if x >= clip_x1 {
                break;
            }
            x += self.draw_glyph_clipped(c, x, y, ch, rgb, clip_x0, clip_y0, clip_x1, clip_y1);
        }
        x
    }
}

/// Owned or mapped shared font handle for EL0 processes.
#[derive(Clone, Copy)]
pub struct MappedFont {
    pub shm_cap: u32,
    pub va: usize,
    pub size: usize,
}

impl MappedFont {
    pub const fn empty() -> Self {
        Self {
            shm_cap: 0,
            va: 0,
            size: 0,
        }
    }

    pub fn as_font(&self) -> Option<VfnFont<'_>> {
        if self.va == 0 || self.size < 16 {
            return None;
        }
        let slice = unsafe { core::slice::from_raw_parts(self.va as *const u8, self.size) };
        VfnFont::parse(slice)
    }

    /// Map shared read-only font directly from `"veltrix.wm"` (`WM_OP_GET_FONT_SHM`),
    /// falling back to V-FS `/boot/fonts/vos_ui16.vfn` if compositor didn't supply one.
    pub fn load_from_wm(wm_ep: u32) -> Option<Self> {
        if wm_ep != 0 {
            let mut req = IpcMsg::empty();
            req.tag = WM_OP_GET_FONT_SHM;
            let mut rep = IpcMsg::empty();
            if ipc_call(wm_ep, &req, &mut rep) == E_OK
                && rep.tag == 0
                && rep.cap != CAP_NONE
                && rep.len >= 4
            {
                let size = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]])
                    as usize;
                let va = shm_map(rep.cap, 0, SHM_MAP_READ);
                if va > 0 {
                    let mapped = Self {
                        shm_cap: rep.cap,
                        va: va as usize,
                        size,
                    };
                    if mapped.as_font().is_some() {
                        return Some(mapped);
                    }
                    let _ = shm_unmap(va as usize);
                }
                let _ = cap_close(rep.cap);
            }
        }
        None
    }

    /// Load `/boot/fonts/vos_ui16.vfn` from V-FS into a page-aligned V-SHM segment
    /// (used by `v_desktop` as the single shared RO font authority).
    pub fn load_from_vfs(vfs_ep: u32) -> Option<Self> {
        if vfs_ep == 0 {
            return None;
        }
        let Ok((fd, size_u32, _)) = vfs_open(vfs_ep, "/boot/fonts/vos_ui16.vfn") else {
            return None;
        };
        let size = size_u32 as usize;
        if size < 16 || size > 2 * 1024 * 1024 {
            let _ = vfs_close(vfs_ep, fd);
            return None;
        }
        let shm_res = shm_create(size);
        if shm_res <= 0 {
            let _ = vfs_close(vfs_ep, fd);
            return None;
        }
        let shm_cap = shm_res as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va <= 0 {
            let _ = cap_close(shm_cap);
            let _ = vfs_close(vfs_ep, fd);
            return None;
        }
        let tmp_shm = shm_create(32768);
        if tmp_shm <= 0 {
            let _ = shm_unmap(va as usize);
            let _ = cap_close(shm_cap);
            let _ = vfs_close(vfs_ep, fd);
            return None;
        }
        let tmp_cap = tmp_shm as u32;
        let tmp_va = shm_map(tmp_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        let mut ok = true;
        if tmp_va <= 0 {
            ok = false;
        } else {
            let mut off = 0usize;
            while off < size {
                let want = (size - off).min(32768) as u32;
                match vfs_read_shm(vfs_ep, fd, want, tmp_cap) {
                    Ok(got) if got > 0 => {
                        let g = (got as usize).min(size - off);
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                tmp_va as usize as *const u8,
                                (va as usize + off) as *mut u8,
                                g,
                            );
                        }
                        off += g;
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            let _ = shm_unmap(tmp_va as usize);
        }
        let _ = cap_close(tmp_cap);
        let _ = vfs_close(vfs_ep, fd);

        if ok {
            let mapped = Self {
                shm_cap,
                va: va as usize,
                size,
            };
            if mapped.as_font().is_some() {
                return Some(mapped);
            }
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);
        None
    }

    pub fn close(&mut self) {
        if self.va != 0 {
            let _ = shm_unmap(self.va);
            self.va = 0;
        }
        if self.shm_cap != 0 {
            let _ = cap_close(self.shm_cap);
            self.shm_cap = 0;
        }
        self.size = 0;
    }
}

/// Convenience free helper for drawing UTF-8 text with optional AA `VfnFont` and clean fallback.
pub fn draw_text_utf8(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    x: i32,
    y: i32,
    max_x: i32,
    s: &str,
    rgb: u32,
) -> i32 {
    if let Some(f) = font {
        f.draw_str_clipped(c, x, y, s, rgb, x, 0, max_x, c.height)
    } else {
        let mut cx = x;
        for &b in s.as_bytes() {
            if cx + 8 > max_x {
                break;
            }
            if b >= 0x20 && b < 0x7f {
                let g = glyph_8x16(b);
                for r in 0..16i32 {
                    let bits = g[r as usize];
                    for col in 0..8i32 {
                        if (bits & (0x80 >> col)) != 0 {
                            c.put_px(cx + col, y + r, rgb);
                        }
                    }
                }
                cx += 8;
            }
        }
        cx
    }
}

pub fn measure_text_utf8(font: Option<&VfnFont<'_>>, s: &str) -> i32 {
    if let Some(f) = font {
        f.measure_str(s)
    } else {
        (s.chars().count() as i32) * 8
    }
}

pub fn draw_u64_utf8(
    c: &mut Canvas<'_>,
    font: Option<&VfnFont<'_>>,
    x: i32,
    y: i32,
    max_x: i32,
    mut v: u64,
    rgb: u32,
) -> i32 {
    let mut tmp = [0u8; 24];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    let s = core::str::from_utf8(&tmp[..n]).unwrap_or("0");
    draw_text_utf8(c, font, x, y, max_x, s, rgb)
}
