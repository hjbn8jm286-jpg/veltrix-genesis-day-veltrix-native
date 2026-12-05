#!/usr/bin/env python3
"""Generate Veltrix OS 0.3.0 HORIZON anti-aliased Latin + CJK 4-bit font atlas (`vos_ui16.vfn`).

Binary format `VFN1` (all little-endian):
  Header (16 bytes):
    [0..4]   magic = b"VFN1"
    [4..6]   version = 1 (u16)
    [6..8]   line_height (u16, e.g. 18)
    [8..12]  glyph_count (u32)
    [12..16] reserved = 0 (u32)
  Sorted Index Table (`glyph_count * 16` bytes, sorted ascending by `codepoint`):
    [0..4]   codepoint (u32)
    [4]      width (u8)
    [5]      height (u8)
    [6]      xoff (i8)
    [7]      yoff (i8)
    [8]      advance (u8)
    [9..12]  pad (3 bytes)
    [12..16] data_off (u32, byte offset from start of file to 4-bit packed nibbles)
  Payload:
    Packed 4-bit-per-pixel alpha nibbles (`hi = even pixel >> 4, lo = odd pixel >> 4`,
    padded to whole bytes per glyph, `ceil(width * height / 2)` bytes).
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont


def collect_codepoints() -> list[int]:
    cps: set[int] = set()
    # Printable ASCII + Latin-1 supplements + common symbols
    for cp in range(0x20, 0x7F):
        cps.add(cp)
    for cp in [
        0x00A0, 0x00B0, 0x00B7, 0x00D7, 0x00F7,
        0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2026,
        0x2190, 0x2191, 0x2192, 0x2193, 0x2194,
        0x25A0, 0x25A1, 0x25B2, 0x25BC, 0x25C6, 0x25CB, 0x25CF,
        0x2713, 0x2715,
        # CJK fullwidth punctuation & brackets
        0x3000, 0x3001, 0x3002, 0x300A, 0x300B, 0x300C, 0x300D, 0x3010, 0x3011,
        0xFF01, 0xFF08, 0xFF09, 0xFF0C, 0xFF0E, 0xFF1A, 0xFF1B, 0xFF1F,
    ]:
        cps.add(cp)

    # GB2312 Level-1 (sections 16..55, 94 chars each => 3,755 most common Simplified Chinese chars)
    # plus key Level-2 OS/tech/UI chars via gb18030 decoding!
    for q in range(16, 56):
        for w in range(1, 95):
            if q == 55 and w > 89:
                continue
            b = bytes([0xA0 + q, 0xA0 + w])
            try:
                ch = b.decode("gb2312")
                if len(ch) == 1:
                    cps.add(ord(ch))
            except UnicodeDecodeError:
                pass

    # Extra essential modern & OS UI / crypto / messaging Chinese characters
    extra = (
        "帧缓冲分辨率抗锯齿矢量桌面任务栏启动器通知设置主题深浅窗口最小最大化"
        "拖动缩放焦点层级滚动剪贴板右键菜单弹窗文件选择器回收无响应强制退出"
        "私人通信域密文信件回忆录纪念书导出验证密钥安全审计隔离节点联邦跨域"
        "离线重连语音视频屏幕捕获麦克风扬声器会议智能体审批任务闭环额度预算"
        "系统安装恢复备份回滚卸载更新包管理器磁盘分区虚拟环境状态矩阵调试"
    )
    for ch in extra:
        cps.add(ord(ch))

    return sorted(cps)


def load_fonts():
    latin_paths = [
        "/System/Library/Fonts/HelveticaNeue.ttc",
        "/System/Library/Fonts/Avenir Next.ttc",
        "/System/Library/Fonts/Geneva.ttf",
    ]
    cjk_paths = [
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    ]
    latin_font = None
    for p in latin_paths:
        if Path(p).is_file():
            latin_font = ImageFont.truetype(p, 13, index=0)
            break
    cjk_font = None
    for p in cjk_paths:
        if Path(p).is_file():
            cjk_font = ImageFont.truetype(p, 14, index=0)
            break
    if latin_font is None or cjk_font is None:
        raise RuntimeError("Missing macOS system fonts for VFN1 generation")
    return latin_font, cjk_font


def render_glyph(cp: int, font: ImageFont.FreeTypeFont, line_h: int) -> tuple[int, int, int, int, int, bytes]:
    ch = chr(cp)
    canvas_w = 24
    canvas_h = 24
    baseline_y = 14
    img = Image.new("L", (canvas_w, canvas_h), 0)
    draw = ImageDraw.Draw(img)
    # Use anchor="ls" (left baseline) for consistent vertical alignment across Latin and CJK!
    try:
        draw.text((2, baseline_y), ch, fill=255, font=font, anchor="ls")
    except Exception:
        draw.text((2, 1), ch, fill=255, font=font)

    adv_f = draw.textlength(ch, font=font)
    adv = max(4, min(20, int(round(adv_f))))
    if cp == 0x20:
        return (0, 0, 0, 0, max(5, adv), b"")

    bbox = img.getbbox()
    if bbox is None:
        return (0, 0, 0, 0, adv, b"")

    x0, y0, x1, y1 = bbox
    # Clamp within [0..canvas_w, 0..line_h]
    y0 = max(0, y0)
    y1 = min(line_h, max(y0 + 1, y1))
    w = min(22, x1 - x0)
    h = min(line_h, y1 - y0)
    xoff = max(-4, min(8, x0 - 2))
    yoff = max(0, min(line_h - 1, y0))

    raw = img.crop((x0, y0, x0 + w, y0 + h)).tobytes()
    # Pack 2 pixels per byte (4-bit quantized alpha 0..15)
    packed = bytearray((len(raw) + 1) // 2)
    for i, px in enumerate(raw):
        nib = min(15, (px + 8) >> 4)
        if (i & 1) == 0:
            packed[i >> 1] |= nib << 4
        else:
            packed[i >> 1] |= nib
    return (w, h, xoff, yoff, adv, bytes(packed))


def build_vfn1(out_path: Path) -> None:
    line_h = 18
    latin_font, cjk_font = load_fonts()
    cps = collect_codepoints()

    records: list[tuple[int, int, int, int, int, int, bytes]] = []
    for cp in cps:
        font = latin_font if cp < 0x0370 else cjk_font
        w, h, xoff, yoff, adv, nibs = render_glyph(cp, font, line_h)
        records.append((cp, w, h, xoff, yoff, adv, nibs))

    header_sz = 16
    index_sz = len(records) * 16
    payload = bytearray()
    index_bytes = bytearray()

    for cp, w, h, xoff, yoff, adv, nibs in records:
        off = header_sz + index_sz + len(payload)
        payload.extend(nibs)
        index_bytes.extend(
            struct.pack("<IBBbbB3xI", cp, w, h, xoff, yoff, adv, off)
        )

    header = struct.pack("<4sHHII", b"VFN1", 1, line_h, len(records), 0)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + index_bytes + payload)
    print(f"[mkfont] wrote {out_path} ({len(records)} glyphs, {out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "target" / "assets" / "vos_ui16.vfn"
    build_vfn1(out)
