//! Optional linear scanout for QEMU's AArch64 virt machine and EDK2 ramfb GOP.
use core::{arch::asm, ptr};
use uefi::boot::{self, AllocateType, OpenProtocolAttributes, OpenProtocolParams};
use uefi::mem::memory_map::MemoryType;
use uefi::proto::device_path::DevicePath;
use uefi::Handle;
use veltrix_abi::FB_FMT_BGRX8888;
use veltrix_display::FbDescriptor;
use veltrix_pmm::PAGE_SIZE;

// QEMU Arm virt's fw-cfg-mmio region (data, select, DMA). Only touch it after
// the active GOP's device path identifies EDK2's QEMU ramfb driver.
const FW_CFG: usize = 0x0902_0000;
const DMA_SELECT: u32 = 1 << 3;
const DMA_WRITE: u32 = 1 << 4;
const RAMFB_PATH_PREFIX: [u8; 20] = [
    1, 4, 20, 0, 0xa1, 0x23, 0x74, 0x55, 0xab, 0x63, 0x6c, 0x40,
    0xbe, 0x7e, 0x91, 0xcd, 0xbc, 0x08, 0xc4, 0x57,
];

fn ramfb_gop(handle: Handle) -> bool {
    let params = OpenProtocolParams { handle, agent: boot::image_handle(), controller: None };
    let Ok(path) = (unsafe { boot::open_protocol::<DevicePath>(params, OpenProtocolAttributes::GetProtocol) }) else {
        return false;
    };
    path.as_bytes().starts_with(&RAMFB_PATH_PREFIX)
}

unsafe fn select(key: u16) {
    ptr::write_volatile((FW_CFG + 8) as *mut u16, key.to_be());
    asm!("dsb sy", options(nostack));
}

unsafe fn read<const N: usize>() -> [u8; N] {
    core::array::from_fn(|_| ptr::read_volatile(FW_CFG as *const u8))
}

unsafe fn ramfb_selector() -> Option<u16> {
    select(0);
    if &read::<4>() != b"QEMU" { return None; }
    select(1);
    if u32::from_le_bytes(read()) & 2 == 0 { return None; }
    select(0x19);
    let entries = u32::from_be_bytes(read());
    if entries > 1024 { return None; }
    for _ in 0..entries {
        let size = u32::from_be_bytes(read());
        let key = u16::from_be_bytes(read());
        let _reserved = read::<2>();
        let name = read::<56>();
        if size == 28 && name.starts_with(b"etc/ramfb\0") && key >= 0x20 && key < 0x4000 {
            return Some(key);
        }
    }
    None
}

pub fn configure(handle: Handle, width: usize, height: usize) -> Option<FbDescriptor> {
    if !matches!((width, height), (1280, 720) | (1920, 1080)) || !ramfb_gop(handle) {
        return None;
    }
    let stride = width.checked_mul(4)?;
    let size = stride.checked_mul(height)?;
    let pages = size.div_ceil(PAGE_SIZE);
    if size > veltrix_nexus::MAX_SHM_PAGES * PAGE_SIZE { return None; }
    let key = unsafe { ramfb_selector()? };
    // LOADER_DATA survives ExitBootServices and is excluded from VOS's physical
    // allocator. Existing kernel_takeover reserves and maps the approved visible range.
    let frame = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages).ok()?;
    let Ok(staging) = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1) else {
        unsafe { let _ = boot::free_pages(frame, pages); }
        return None;
    };
    let address = frame.as_ptr() as usize;
    let dma = staging.as_ptr();
    // Descriptor and payload are placed in separate halves of an exclusive DMA
    // page. Neither stack data nor a user-supplied address is exposed to fw_cfg.
    let status = unsafe {
        ptr::write_bytes(frame.as_ptr(), 0, pages * PAGE_SIZE);
        veltrix_vmm::clean_dcache_range(address, pages * PAGE_SIZE);
        let payload = dma.add(PAGE_SIZE / 2);
        let mut cfg = [0u8; 28];
        cfg[0..8].copy_from_slice(&(address as u64).to_be_bytes());
        cfg[8..12].copy_from_slice(&0x3432_5258u32.to_be_bytes());
        cfg[16..20].copy_from_slice(&(width as u32).to_be_bytes());
        cfg[20..24].copy_from_slice(&(height as u32).to_be_bytes());
        cfg[24..28].copy_from_slice(&(stride as u32).to_be_bytes());
        ptr::copy_nonoverlapping(cfg.as_ptr(), payload, cfg.len());
        ptr::write(dma.cast::<u32>(), (((key as u32) << 16) | DMA_SELECT | DMA_WRITE).to_be());
        ptr::write(dma.add(4).cast::<u32>(), (cfg.len() as u32).to_be());
        ptr::write(dma.add(8).cast::<u64>(), (payload as u64).to_be());
        veltrix_vmm::clean_dcache_range(payload as usize, cfg.len());
        veltrix_vmm::clean_dcache_range(dma as usize, 16);
        ptr::write_volatile((FW_CFG + 16) as *mut u64, (dma as u64).to_be());
        asm!("dsb sy", options(nostack));
        let mut ctrl = u32::MAX;
        for _ in 0..100_000 {
            asm!("dc ivac, {0}", "dsb sy", in(reg) dma, options(nostack));
            ctrl = u32::from_be(ptr::read_volatile(dma.cast::<u32>()));
            if ctrl & !1 == 0 { break; }
        }
        ctrl
    };
    if status & !1 != 0 {
        // A device may still own both buffers. Keep this bounded, one-time
        // boot allocation reserved instead of recycling a live DMA target.
        veltrix_uart::print("[ramfb] DMA timed out; buffers retained\r\n");
        return None;
    }
    unsafe { let _ = boot::free_pages(staging, 1); }
    if status != 0 {
        unsafe { let _ = boot::free_pages(frame, pages); }
        return None;
    }
    Some(FbDescriptor { phys_base: address, size_bytes: size, width: width as u32,
        height: height as u32, stride_pixels: width as u32, pixel_format: FB_FMT_BGRX8888, in_ram: true })
}
