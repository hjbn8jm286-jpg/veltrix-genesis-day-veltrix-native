#![no_std]

//! Veltrix Native — F01 Self-developed VirtIO 1.0 MMIO Block Driver.
//! Supports QEMU `virt` VirtIO-MMIO slots (`0x0A00_0000..0x0A00_4000`, SPI IRQs `48..79`),
//! both Modern (v2) and Legacy (v1) MMIO transports, feature negotiation (`VIRTIO_BLK_F_RO`,
//! `VIRTIO_F_VERSION_1`), DMA Split Virtqueues with ARM64 `dsb sy` memory barriers,
//! GIC IRQ acknowledgement, strict bounds/RO enforcement, and concurrent request serialization.

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use veltrix_gic;
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_timer;
use veltrix_uart;

pub mod input;
pub mod net;
pub mod rng;
pub mod sound;

pub const VIRTIO_MMIO_BASE: usize = 0x0A00_0000;
pub const VIRTIO_MMIO_STRIDE: usize = 0x200;
pub const VIRTIO_MMIO_SLOTS: usize = 32;
pub const VIRTIO_MMIO_IRQ_BASE: u32 = 48; // SPI 16 -> INTID 48

pub const SECTOR_SIZE: usize = 512;
pub const MAX_SECTORS_PER_IO: usize = 64; // 32 KiB per DMA transfer
pub const MAX_BLK_DEVS: usize = 4;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_DEV_BLK: u32 = 2;

// VirtIO MMIO register offsets
const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_GUEST_PAGE_SIZE: usize = 0x028; // v1
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_ALIGN: usize = 0x03C; // v1
const REG_QUEUE_PFN: usize = 0x040; // v1
const REG_QUEUE_READY: usize = 0x044; // v2
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_AVAIL_LOW: usize = 0x090;
const REG_QUEUE_AVAIL_HIGH: usize = 0x094;
const REG_QUEUE_USED_LOW: usize = 0x0A0;
const REG_QUEUE_USED_HIGH: usize = 0x0A4;
const REG_CONFIG: usize = 0x100;

// Device status bits
const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const STATUS_FAILED: u32 = 128;

// Feature bits
const VIRTIO_BLK_F_RO: u32 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32

// Virtqueue descriptor flags
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

// VirtIO block request types & status
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const QUEUE_SIZE: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkError {
    NoDevice,
    OutOfBounds,
    ReadOnly,
    BadBuffer,
    IoError,
    Unsupported,
    Timeout,
    Busy,
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceInfo {
    pub id: usize,
    pub mmio_base: usize,
    pub irq: u32,
    pub version: u32,
    pub capacity_sectors: u64,
    pub sector_size: u32,
    pub read_only: bool,
    /// True when `VIRTIO_BLK_F_FLUSH` was negotiated with the device.
    pub flush_supported: bool,
}

pub static BLK_READ_OPS: AtomicU64 = AtomicU64::new(0);
pub static BLK_WRITE_OPS: AtomicU64 = AtomicU64::new(0);
pub static BLK_FLUSH_OPS: AtomicU64 = AtomicU64::new(0);
pub static BLK_ERRORS: AtomicU64 = AtomicU64::new(0);
pub static BLK_IRQS: AtomicU64 = AtomicU64::new(0);

struct VirtioBlkDev {
    present: bool,
    mmio_base: usize,
    irq: u32,
    version: u32,
    capacity_sectors: u64,
    read_only: bool,
    flush_supported: bool,
    /// 2 contiguous 4 KiB pages: page 0 = desc + avail, page 1 = used (4K aligned for v1 & v2)
    vq_dma: usize,
    /// 9 contiguous 4 KiB pages: page 0 = hdr + status, pages 1..9 = 32 KiB bounce buffer
    io_dma: usize,
    last_used_idx: u16,
    avail_idx: u16,
    busy: AtomicBool,
}

impl VirtioBlkDev {
    const fn empty() -> Self {
        Self {
            present: false,
            mmio_base: 0,
            irq: 0,
            version: 0,
            capacity_sectors: 0,
            read_only: false,
            flush_supported: false,
            vq_dma: 0,
            io_dma: 0,
            last_used_idx: 0,
            avail_idx: 0,
            busy: AtomicBool::new(false),
        }
    }

    #[inline]
    unsafe fn r32(&self, off: usize) -> u32 {
        read_volatile((self.mmio_base + off) as *const u32)
    }

    #[inline]
    unsafe fn w32(&self, off: usize, val: u32) {
        write_volatile((self.mmio_base + off) as *mut u32, val);
    }

    fn desc_ptr(&self) -> *mut VirtqDesc {
        self.vq_dma as *mut VirtqDesc
    }

    fn avail_ptr(&self) -> *mut VirtqAvail {
        (self.vq_dma + 16 * QUEUE_SIZE) as *mut VirtqAvail
    }

    fn used_ptr(&self) -> *mut VirtqUsed {
        (self.vq_dma + PAGE_SIZE) as *mut VirtqUsed
    }

    fn hdr_ptr(&self) -> *mut VirtioBlkReqHdr {
        self.io_dma as *mut VirtioBlkReqHdr
    }

    fn status_ptr(&self) -> *mut u8 {
        (self.io_dma + 64) as *mut u8
    }

    fn bounce_ptr(&self) -> *mut u8 {
        (self.io_dma + PAGE_SIZE) as *mut u8
    }

    fn acquire(&self) -> bool {
        let mut spins = 0u64;
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins += 1;
            if spins > 50_000_000 {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    fn release(&self) {
        self.busy.store(false, Ordering::Release);
    }

    unsafe fn init_slot(&mut self, base: usize, irq: u32) -> bool {
        self.mmio_base = base;
        self.irq = irq;

        let magic = self.r32(REG_MAGIC);
        if magic != VIRTIO_MAGIC {
            return false;
        }
        let version = self.r32(REG_VERSION);
        if version != 1 && version != 2 {
            return false;
        }
        let dev_id = self.r32(REG_DEVICE_ID);
        if dev_id != VIRTIO_DEV_BLK {
            return false;
        }
        self.version = version;

        // 1. Reset device
        self.w32(REG_STATUS, 0);
        dsb_sy();

        // 2. ACKNOWLEDGE | DRIVER
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dsb_sy();

        // 3. Feature negotiation
        self.w32(REG_DEVICE_FEATURES_SEL, 0);
        dsb_sy();
        let dev_feat_lo = self.r32(REG_DEVICE_FEATURES);
        self.read_only = (dev_feat_lo & VIRTIO_BLK_F_RO) != 0;
        self.flush_supported = (dev_feat_lo & VIRTIO_BLK_F_FLUSH) != 0;

        self.w32(REG_DEVICE_FEATURES_SEL, 1);
        dsb_sy();
        let dev_feat_hi = self.r32(REG_DEVICE_FEATURES);

        // Accept RO + FLUSH if offered; negotiate VERSION_1 on v2 devices.
        let drv_feat_lo = dev_feat_lo & (VIRTIO_BLK_F_RO | VIRTIO_BLK_F_FLUSH);
        let drv_feat_hi = if version == 2 {
            dev_feat_hi & VIRTIO_F_VERSION_1_HI
        } else {
            0
        };
        self.w32(REG_DRIVER_FEATURES_SEL, 0);
        self.w32(REG_DRIVER_FEATURES, drv_feat_lo);
        self.w32(REG_DRIVER_FEATURES_SEL, 1);
        self.w32(REG_DRIVER_FEATURES, drv_feat_hi);
        dsb_sy();

        if version == 2 {
            self.w32(
                REG_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
            );
            dsb_sy();
            if (self.r32(REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                self.w32(REG_STATUS, STATUS_FAILED);
                return false;
            }
        } else {
            self.w32(REG_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
        }

        // 4. Read capacity from config space (64-bit sector count)
        let cap_lo = self.r32(REG_CONFIG) as u64;
        let cap_hi = self.r32(REG_CONFIG + 4) as u64;
        self.capacity_sectors = cap_lo | (cap_hi << 32);
        if self.capacity_sectors == 0 {
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        }

        // 5. Setup Virtqueue 0
        self.w32(REG_QUEUE_SEL, 0);
        dsb_sy();
        let qmax = self.r32(REG_QUEUE_NUM_MAX);
        if qmax < QUEUE_SIZE as u32 {
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        }

        let Some(vq_dma) = PhysAllocator::alloc_contiguous(2) else {
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        };
        let Some(io_dma) = PhysAllocator::alloc_contiguous(9) else {
            let _ = PhysAllocator::free_contiguous(vq_dma, 2);
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        };
        core::ptr::write_bytes(vq_dma as *mut u8, 0, 2 * PAGE_SIZE);
        core::ptr::write_bytes(io_dma as *mut u8, 0, 9 * PAGE_SIZE);

        self.vq_dma = vq_dma;
        self.io_dma = io_dma;
        self.last_used_idx = 0;
        self.avail_idx = 0;

        self.w32(REG_QUEUE_NUM, QUEUE_SIZE as u32);
        if version == 2 {
            let desc_pa = self.desc_ptr() as u64;
            let avail_pa = self.avail_ptr() as u64;
            let used_pa = self.used_ptr() as u64;
            self.w32(REG_QUEUE_DESC_LOW, desc_pa as u32);
            self.w32(REG_QUEUE_DESC_HIGH, (desc_pa >> 32) as u32);
            self.w32(REG_QUEUE_AVAIL_LOW, avail_pa as u32);
            self.w32(REG_QUEUE_AVAIL_HIGH, (avail_pa >> 32) as u32);
            self.w32(REG_QUEUE_USED_LOW, used_pa as u32);
            self.w32(REG_QUEUE_USED_HIGH, (used_pa >> 32) as u32);
            dsb_sy();
            self.w32(REG_QUEUE_READY, 1);
            dsb_sy();
            self.w32(
                REG_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            );
        } else {
            self.w32(REG_QUEUE_ALIGN, PAGE_SIZE as u32);
            self.w32(REG_QUEUE_PFN, (vq_dma / PAGE_SIZE) as u32);
            dsb_sy();
            self.w32(
                REG_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK,
            );
        }
        dsb_sy();

        // Enable SPI interrupt in GICv3
        veltrix_gic::enable(irq);

        self.present = true;
        true
    }

    fn do_io(&mut self, write: bool, lba: u64, buf: &mut [u8]) -> Result<usize, BlkError> {
        if !self.present {
            return Err(BlkError::NoDevice);
        }
        if buf.is_empty() || buf.len() % SECTOR_SIZE != 0 {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::BadBuffer);
        }
        let sectors = (buf.len() / SECTOR_SIZE) as u64;
        if sectors as usize > MAX_SECTORS_PER_IO {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::BadBuffer);
        }
        let Some(end_lba) = lba.checked_add(sectors) else {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::OutOfBounds);
        };
        if end_lba > self.capacity_sectors {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::OutOfBounds);
        }
        if write && self.read_only {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::ReadOnly);
        }

        veltrix_exception::preempt_disable();
        let res = if self.acquire() {
            let r = unsafe { self.do_io_locked(write, lba, buf) };
            self.release();
            r
        } else {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            Err(BlkError::Busy)
        };
        veltrix_exception::preempt_enable();
        res
    }

    unsafe fn do_io_locked(
        &mut self,
        write: bool,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<usize, BlkError> {
        let used = self.used_ptr();
        // If a previous request timed out while still in flight on QEMU, drain its
        // completion before reusing descriptor chain 0..2 or status/bounce DMA pages.
        if self.last_used_idx != self.avail_idx {
            let drain_start = veltrix_timer::ticks();
            let mut drain_spins = 0u64;
            loop {
                dsb_sy();
                let cur_used = read_volatile(&(*used).idx);
                if cur_used == self.avail_idx {
                    self.last_used_idx = cur_used;
                    let isr = self.r32(REG_INTERRUPT_STATUS);
                    if isr != 0 {
                        self.w32(REG_INTERRUPT_ACK, isr);
                    }
                    break;
                }
                drain_spins += 1;
                let timed_out = if drain_start > 0 {
                    veltrix_timer::ticks().saturating_sub(drain_start) > 500
                } else {
                    drain_spins > 500_000_000
                };
                if timed_out {
                    BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                    return Err(BlkError::Timeout);
                }
                core::hint::spin_loop();
            }
        }

        // Populate request header + bounce buffer
        let hdr = VirtioBlkReqHdr {
            req_type: if write {
                VIRTIO_BLK_T_OUT
            } else {
                VIRTIO_BLK_T_IN
            },
            reserved: 0,
            sector: lba,
        };
        write_volatile(self.hdr_ptr(), hdr);
        write_volatile(self.status_ptr(), 0xFF);
        if write {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), self.bounce_ptr(), buf.len());
        }

        // Build 3-descriptor chain: [0]=header (RO), [1]=data (RO for write / WO for read), [2]=status (WO)
        let desc = self.desc_ptr();
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: self.hdr_ptr() as u64,
                len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: self.bounce_ptr() as u64,
                len: buf.len() as u32,
                flags: VIRTQ_DESC_F_NEXT | if write { 0 } else { VIRTQ_DESC_F_WRITE },
                next: 2,
            },
        );
        write_volatile(
            desc.add(2),
            VirtqDesc {
                addr: self.status_ptr() as u64,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );

        // Publish descriptor chain to avail ring with ARM64 write barrier
        let avail = self.avail_ptr();
        let ring_slot = (self.avail_idx as usize) % QUEUE_SIZE;
        write_volatile(&mut (*avail).ring[ring_slot], 0);
        dsb_sy();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        write_volatile(&mut (*avail).idx, self.avail_idx);
        dsb_sy();

        // Notify device queue 0
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        // Wait for exact completion (used.idx catches up to avail_idx) with bounded timeout (5s)
        let start_tick = veltrix_timer::ticks();
        let mut spins = 0u64;
        loop {
            dsb_sy();
            let cur_used = read_volatile(&(*used).idx);
            if cur_used == self.avail_idx {
                self.last_used_idx = cur_used;
                break;
            }
            spins += 1;
            let timed_out = if start_tick > 0 {
                veltrix_timer::ticks().saturating_sub(start_tick) > 500
            } else {
                spins > 500_000_000
            };
            if timed_out {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                return Err(BlkError::Timeout);
            }
            core::hint::spin_loop();
        }

        // Acknowledge interrupt if not already cleared by IRQ handler
        let isr = self.r32(REG_INTERRUPT_STATUS);
        if isr != 0 {
            self.w32(REG_INTERRUPT_ACK, isr);
        }

        dsb_sy();
        let status = read_volatile(self.status_ptr());
        match status {
            VIRTIO_BLK_S_OK => {
                if !write {
                    core::ptr::copy_nonoverlapping(self.bounce_ptr(), buf.as_mut_ptr(), buf.len());
                    BLK_READ_OPS.fetch_add(1, Ordering::Relaxed);
                } else {
                    BLK_WRITE_OPS.fetch_add(1, Ordering::Relaxed);
                }
                Ok(buf.len())
            }
            VIRTIO_BLK_S_UNSUPP => {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                Err(BlkError::Unsupported)
            }
            VIRTIO_BLK_S_IOERR | _ => {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                Err(BlkError::IoError)
            }
        }
    }

    /// Issue `VIRTIO_BLK_T_FLUSH` (header + status only). Requires negotiated FLUSH.
    fn do_flush(&mut self) -> Result<(), BlkError> {
        if !self.present {
            return Err(BlkError::NoDevice);
        }
        if !self.flush_supported {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(BlkError::Unsupported);
        }
        veltrix_exception::preempt_disable();
        let res = if self.acquire() {
            let r = unsafe { self.do_flush_locked() };
            self.release();
            r
        } else {
            BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
            Err(BlkError::Busy)
        };
        veltrix_exception::preempt_enable();
        res
    }

    unsafe fn do_flush_locked(&mut self) -> Result<(), BlkError> {
        let used = self.used_ptr();
        if self.last_used_idx != self.avail_idx {
            let drain_start = veltrix_timer::ticks();
            let mut drain_spins = 0u64;
            loop {
                dsb_sy();
                let cur_used = read_volatile(&(*used).idx);
                if cur_used == self.avail_idx {
                    self.last_used_idx = cur_used;
                    let isr = self.r32(REG_INTERRUPT_STATUS);
                    if isr != 0 {
                        self.w32(REG_INTERRUPT_ACK, isr);
                    }
                    break;
                }
                drain_spins += 1;
                let timed_out = if drain_start > 0 {
                    veltrix_timer::ticks().saturating_sub(drain_start) > 500
                } else {
                    drain_spins > 500_000_000
                };
                if timed_out {
                    BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                    return Err(BlkError::Timeout);
                }
                core::hint::spin_loop();
            }
        }

        let hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_FLUSH,
            reserved: 0,
            sector: 0,
        };
        write_volatile(self.hdr_ptr(), hdr);
        write_volatile(self.status_ptr(), 0xFF);

        // Spec: FLUSH uses header (device-read) + status (device-write); no data descriptor.
        let desc = self.desc_ptr();
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: self.hdr_ptr() as u64,
                len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: self.status_ptr() as u64,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );

        let avail = self.avail_ptr();
        let ring_slot = (self.avail_idx as usize) % QUEUE_SIZE;
        write_volatile(&mut (*avail).ring[ring_slot], 0);
        dsb_sy();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        write_volatile(&mut (*avail).idx, self.avail_idx);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        let start_tick = veltrix_timer::ticks();
        let mut spins = 0u64;
        loop {
            dsb_sy();
            let cur_used = read_volatile(&(*used).idx);
            if cur_used == self.avail_idx {
                self.last_used_idx = cur_used;
                break;
            }
            spins += 1;
            let timed_out = if start_tick > 0 {
                veltrix_timer::ticks().saturating_sub(start_tick) > 500
            } else {
                spins > 500_000_000
            };
            if timed_out {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                return Err(BlkError::Timeout);
            }
            core::hint::spin_loop();
        }

        let isr = self.r32(REG_INTERRUPT_STATUS);
        if isr != 0 {
            self.w32(REG_INTERRUPT_ACK, isr);
        }
        dsb_sy();
        match read_volatile(self.status_ptr()) {
            VIRTIO_BLK_S_OK => {
                BLK_FLUSH_OPS.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            VIRTIO_BLK_S_UNSUPP => {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                Err(BlkError::Unsupported)
            }
            _ => {
                BLK_ERRORS.fetch_add(1, Ordering::Relaxed);
                Err(BlkError::IoError)
            }
        }
    }
}

struct VirtioBlkManager {
    devs: [VirtioBlkDev; MAX_BLK_DEVS],
    count: usize,
}

impl VirtioBlkManager {
    const fn new() -> Self {
        const EMPTY: VirtioBlkDev = VirtioBlkDev::empty();
        Self {
            devs: [EMPTY; MAX_BLK_DEVS],
            count: 0,
        }
    }
}

static mut MGR: VirtioBlkManager = VirtioBlkManager::new();

#[inline(always)]
fn dsb_sy() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Probe all 32 QEMU `virt` VirtIO-MMIO slots and initialize all VirtIO Block devices.
/// Deterministic ordering: read-only boot volume (if any) is placed at index 0,
/// followed by writable data volumes so `dev=0` is always bootfs and `dev=1` is data volume.
pub fn init() -> usize {
    let mut found_slots: [(usize, u32, bool); MAX_BLK_DEVS] = [(0, 0, false); MAX_BLK_DEVS];
    let mut nfound = 0usize;

    // First pass: discover all VirtIO Block MMIO slots
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
        let irq = VIRTIO_MMIO_IRQ_BASE + slot as u32;
        unsafe {
            let magic = read_volatile((base + REG_MAGIC) as *const u32);
            let dev_id = read_volatile((base + REG_DEVICE_ID) as *const u32);
            if magic == VIRTIO_MAGIC && dev_id == VIRTIO_DEV_BLK {
                write_volatile((base + REG_DEVICE_FEATURES_SEL) as *mut u32, 0);
                dsb_sy();
                let feat = read_volatile((base + REG_DEVICE_FEATURES) as *const u32);
                let ro = (feat & VIRTIO_BLK_F_RO) != 0;
                if nfound < MAX_BLK_DEVS {
                    found_slots[nfound] = (base, irq, ro);
                    nfound += 1;
                }
            }
        }
    }

    // Sort so read-only boot disk comes first (index 0), then writable disks by MMIO address
    for i in 0..nfound {
        for j in (i + 1)..nfound {
            let swap = (!found_slots[i].2 && found_slots[j].2)
                || (found_slots[i].2 == found_slots[j].2 && found_slots[j].0 < found_slots[i].0);
            if swap {
                let tmp = found_slots[i];
                found_slots[i] = found_slots[j];
                found_slots[j] = tmp;
            }
        }
    }

    let mut initialized = 0usize;
    unsafe {
        let mgr = &mut *addr_of_mut!(MGR);
        mgr.count = 0;
        for i in 0..nfound {
            let (base, irq, _) = found_slots[i];
            if mgr.devs[initialized].init_slot(base, irq) {
                let d = &mgr.devs[initialized];
                veltrix_uart::print("[virtio-blk] dev=");
                print_u64(initialized as u64);
                veltrix_uart::print(" mmio=");
                print_hex(d.mmio_base as u64);
                veltrix_uart::print(" irq=");
                print_u64(d.irq as u64);
                veltrix_uart::print(" ver=");
                print_u64(d.version as u64);
                veltrix_uart::print(" sectors=");
                print_u64(d.capacity_sectors);
                veltrix_uart::print(" ro=");
                print_u64(d.read_only as u64);
                veltrix_uart::print(" flush=");
                print_u64(d.flush_supported as u64);
                veltrix_uart::print("\r\n");
                initialized += 1;
            }
        }
        mgr.count = initialized;
    }

    if initialized == 0 {
        veltrix_uart::print("[virtio-blk] no VirtIO-MMIO block devices attached\r\n");
    }
    initialized
}

/// Handle VirtIO-MMIO SPI interrupt (IDs 48..79).
pub fn on_irq(irq: u32) -> bool {
    if irq < VIRTIO_MMIO_IRQ_BASE || irq >= VIRTIO_MMIO_IRQ_BASE + VIRTIO_MMIO_SLOTS as u32 {
        return false;
    }
    if net::on_net_irq(irq) {
        return true;
    }
    if rng::on_rng_irq(irq) {
        return true;
    }
    if input::on_input_irq(irq) {
        return true;
    }
    if sound::on_sound_irq(irq) {
        return true;
    }
    unsafe {
        let mgr = &*addr_of!(MGR);
        for i in 0..mgr.count {
            if mgr.devs[i].present && mgr.devs[i].irq == irq {
                let isr = mgr.devs[i].r32(REG_INTERRUPT_STATUS);
                if isr != 0 {
                    mgr.devs[i].w32(REG_INTERRUPT_ACK, isr);
                    BLK_IRQS.fetch_add(1, Ordering::Relaxed);
                }
                return true;
            }
        }
    }
    false
}

pub fn device_count() -> usize {
    unsafe { (*addr_of!(MGR)).count }
}

pub fn device_info(dev_id: usize) -> Option<DeviceInfo> {
    unsafe {
        let mgr = &*addr_of!(MGR);
        if dev_id >= mgr.count || !mgr.devs[dev_id].present {
            return None;
        }
        let d = &mgr.devs[dev_id];
        Some(DeviceInfo {
            id: dev_id,
            mmio_base: d.mmio_base,
            irq: d.irq,
            version: d.version,
            capacity_sectors: d.capacity_sectors,
            sector_size: SECTOR_SIZE as u32,
            read_only: d.read_only,
            flush_supported: d.flush_supported,
        })
    }
}

/// Read `buf.len() / 512` sectors starting at `lba` from block device `dev_id`.
pub fn read_sectors(dev_id: usize, lba: u64, buf: &mut [u8]) -> Result<usize, BlkError> {
    unsafe {
        let mgr = &mut *addr_of_mut!(MGR);
        if dev_id >= mgr.count || !mgr.devs[dev_id].present {
            return Err(BlkError::NoDevice);
        }
        mgr.devs[dev_id].do_io(false, lba, buf)
    }
}

/// Write `buf.len() / 512` sectors starting at `lba` to block device `dev_id`.
pub fn write_sectors(dev_id: usize, lba: u64, buf: &[u8]) -> Result<usize, BlkError> {
    // SAFETY: do_io with write=true only reads from buf; slice cast avoids duplicating code.
    let mut_ptr = buf.as_ptr() as *mut u8;
    let slice = unsafe { core::slice::from_raw_parts_mut(mut_ptr, buf.len()) };
    unsafe {
        let mgr = &mut *addr_of_mut!(MGR);
        if dev_id >= mgr.count || !mgr.devs[dev_id].present {
            return Err(BlkError::NoDevice);
        }
        mgr.devs[dev_id].do_io(true, lba, slice)
    }
}

/// Durable media barrier: issue VirtIO `FLUSH` when negotiated; else `Unsupported`.
pub fn flush_device(dev_id: usize) -> Result<(), BlkError> {
    unsafe {
        let mgr = &mut *addr_of_mut!(MGR);
        if dev_id >= mgr.count || !mgr.devs[dev_id].present {
            return Err(BlkError::NoDevice);
        }
        mgr.devs[dev_id].do_flush()
    }
}

fn print_u64(v: u64) {
    if v == 0 {
        veltrix_uart::print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut n = v;
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        veltrix_uart::print(s);
    }
}

fn print_hex(v: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    veltrix_uart::print("0x");
    let mut shift = 28i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as usize;
        let s = [HEX[nib]];
        if let Ok(t) = core::str::from_utf8(&s) {
            veltrix_uart::print(t);
        }
        shift -= 4;
    }
}
