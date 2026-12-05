//! VOS Network Foundation 0.1.0 — Self-developed VirtIO MMIO Entropy Device Driver (`virtio-rng-device`).
//! Supports both Legacy VirtIO-MMIO (v1) and Modern VirtIO 1.0 MMIO (v2).
//! Used as a hardware/hypervisor entropy source for `veltrix-rng` CSPRNG seeding & reseeding.

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use veltrix_gic;
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_uart;

const VIRTIO_MMIO_BASE: usize = 0x0A00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;
const VIRTIO_MMIO_IRQ_BASE: u32 = 48;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_DEV_RNG: u32 = 4;

const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_GUEST_PAGE_SIZE: usize = 0x028;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_ALIGN: usize = 0x03C;
const REG_QUEUE_PFN: usize = 0x040;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
const REG_QUEUE_DEVICE_LOW: usize = 0x0A0;
const REG_QUEUE_DEVICE_HIGH: usize = 0x0A4;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const VIRTIO_F_VERSION_1_HIGH: u32 = 1 << 0;

const VIRTQ_DESC_F_WRITE: u16 = 2;
const QSIZE: usize = 8;

pub static RNG_BYTES_READ: AtomicU64 = AtomicU64::new(0);
pub static RNG_IRQS: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QSIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QSIZE],
    avail_event: u16,
}

#[inline]
fn dsb_sy() {
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

struct VirtioRngDev {
    present: bool,
    version: u32,
    mmio_base: usize,
    irq: u32,
    desc_pa: usize,
    avail_pa: usize,
    used_pa: usize,
    buf_pa: usize,
    last_used: u16,
    busy: AtomicBool,
}

impl VirtioRngDev {
    const fn empty() -> Self {
        Self {
            present: false,
            version: 0,
            mmio_base: 0,
            irq: 0,
            desc_pa: 0,
            avail_pa: 0,
            used_pa: 0,
            buf_pa: 0,
            last_used: 0,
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

    unsafe fn init_slot(&mut self, base: usize, irq: u32) -> bool {
        self.mmio_base = base;
        self.irq = irq;
        let ver = self.r32(REG_VERSION);
        if ver != 1 && ver != 2 {
            return false;
        }
        self.version = ver;

        self.w32(REG_STATUS, 0);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE);
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dsb_sy();

        if ver == 1 {
            self.w32(REG_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
            dsb_sy();
        }

        self.w32(REG_DEVICE_FEATURES_SEL, 1);
        dsb_sy();
        let f_hi = self.r32(REG_DEVICE_FEATURES);
        self.w32(REG_DRIVER_FEATURES_SEL, 0);
        self.w32(REG_DRIVER_FEATURES, 0);
        self.w32(REG_DRIVER_FEATURES_SEL, 1);
        self.w32(
            REG_DRIVER_FEATURES,
            if ver == 2 { f_hi & VIRTIO_F_VERSION_1_HIGH } else { 0 },
        );
        dsb_sy();

        if ver == 2 {
            self.w32(
                REG_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
            );
            dsb_sy();
            if (self.r32(REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                self.w32(REG_STATUS, 0);
                return false;
            }
        }

        self.w32(REG_QUEUE_SEL, 0);
        dsb_sy();
        if (self.r32(REG_QUEUE_NUM_MAX) as usize) < QSIZE {
            self.w32(REG_STATUS, 0);
            return false;
        }

        let (desc_pa, avail_pa, used_pa) = if ver == 1 {
            let Some(ring_pa) = PhysAllocator::alloc_contiguous(2) else {
                return false;
            };
            core::ptr::write_bytes(ring_pa as *mut u8, 0, 2 * PAGE_SIZE);
            self.w32(REG_QUEUE_NUM, QSIZE as u32);
            self.w32(REG_QUEUE_ALIGN, PAGE_SIZE as u32);
            self.w32(REG_QUEUE_PFN, (ring_pa / PAGE_SIZE) as u32);
            dsb_sy();
            (ring_pa, ring_pa + 16 * QSIZE, ring_pa + PAGE_SIZE)
        } else {
            let Some(d) = PhysAllocator::alloc() else {
                return false;
            };
            let Some(a) = PhysAllocator::alloc() else {
                return false;
            };
            let Some(u) = PhysAllocator::alloc() else {
                return false;
            };
            core::ptr::write_bytes(d as *mut u8, 0, PAGE_SIZE);
            core::ptr::write_bytes(a as *mut u8, 0, PAGE_SIZE);
            core::ptr::write_bytes(u as *mut u8, 0, PAGE_SIZE);
            self.w32(REG_QUEUE_NUM, QSIZE as u32);
            self.w32(REG_QUEUE_DESC_LOW, d as u32);
            self.w32(REG_QUEUE_DESC_HIGH, (d as u64 >> 32) as u32);
            self.w32(REG_QUEUE_DRIVER_LOW, a as u32);
            self.w32(REG_QUEUE_DRIVER_HIGH, (a as u64 >> 32) as u32);
            self.w32(REG_QUEUE_DEVICE_LOW, u as u32);
            self.w32(REG_QUEUE_DEVICE_HIGH, (u as u64 >> 32) as u32);
            dsb_sy();
            self.w32(REG_QUEUE_READY, 1);
            dsb_sy();
            (d, a, u)
        };

        let Some(buf_pa) = PhysAllocator::alloc() else {
            return false;
        };
        core::ptr::write_bytes(buf_pa as *mut u8, 0, PAGE_SIZE);

        self.desc_pa = desc_pa;
        self.avail_pa = avail_pa;
        self.used_pa = used_pa;
        self.buf_pa = buf_pa;
        self.last_used = 0;

        let ok_status = if ver == 2 {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK
        } else {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK
        };
        self.w32(REG_STATUS, ok_status);
        dsb_sy();

        veltrix_gic::enable(irq);
        self.present = true;
        true
    }

    unsafe fn read_entropy(&mut self, out: &mut [u8]) -> Result<usize, ()> {
        if !self.present || out.is_empty() {
            return Err(());
        }
        let req_len = out.len().min(256);
        veltrix_exception::preempt_disable();
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            veltrix_exception::preempt_enable();
            return Err(());
        }

        let buf = self.buf_pa as *mut u8;
        core::ptr::write_bytes(buf, 0, req_len);

        let descs = self.desc_pa as *mut VirtqDesc;
        write_volatile(
            descs.add(0),
            VirtqDesc {
                addr: self.buf_pa as u64,
                len: req_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail = &mut *(self.avail_pa as *mut VirtqAvail);
        let aidx = read_volatile(&avail.idx);
        write_volatile(&mut avail.ring[(aidx as usize) % QSIZE], 0);
        dsb_sy();
        write_volatile(&mut avail.idx, aidx.wrapping_add(1));
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        let used = &*(self.used_pa as *const VirtqUsed);
        let expected = self.last_used.wrapping_add(1);
        let mut spins = 0u32;
        while read_volatile(&used.idx) != expected {
            dsb_sy();
            spins = spins.wrapping_add(1);
            if spins > 5_000_000 {
                self.busy.store(false, Ordering::Release);
                veltrix_exception::preempt_enable();
                return Err(());
            }
            core::hint::spin_loop();
        }
        let elem = read_volatile(&used.ring[(self.last_used as usize) % QSIZE]);
        self.last_used = expected;

        let isr = self.r32(REG_INTERRUPT_STATUS);
        if isr != 0 {
            self.w32(REG_INTERRUPT_ACK, isr);
        }

        let got = (elem.len as usize).min(req_len);
        core::ptr::copy_nonoverlapping(buf, out.as_mut_ptr(), got);
        // Zero DMA bounce buffer immediately after copying out entropy
        core::ptr::write_bytes(buf, 0, req_len);

        RNG_BYTES_READ.fetch_add(got as u64, Ordering::Relaxed);
        self.busy.store(false, Ordering::Release);
        veltrix_exception::preempt_enable();
        if got == 0 {
            Err(())
        } else {
            Ok(got)
        }
    }
}

static mut RNG_DEV: VirtioRngDev = VirtioRngDev::empty();

pub fn init_rng() -> bool {
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
        let irq = VIRTIO_MMIO_IRQ_BASE + slot as u32;
        unsafe {
            let magic = read_volatile((base + REG_MAGIC) as *const u32);
            let dev_id = read_volatile((base + REG_DEVICE_ID) as *const u32);
            if magic == VIRTIO_MAGIC && dev_id == VIRTIO_DEV_RNG {
                let dev = &mut *addr_of_mut!(RNG_DEV);
                if dev.init_slot(base, irq) {
                    veltrix_uart::print("[virtio-rng] dev=0 mmio=0x");
                    print_hex_u64(base as u64);
                    veltrix_uart::print(" irq=");
                    print_u64(irq as u64);
                    veltrix_uart::print(" ver=");
                    print_u64(dev.version as u64);
                    veltrix_uart::print("\r\n");
                    return true;
                }
            }
        }
    }
    veltrix_uart::print("[virtio-rng] no VirtIO-MMIO RNG device attached\r\n");
    false
}

pub fn is_present() -> bool {
    unsafe { (*addr_of!(RNG_DEV)).present }
}

pub fn read_entropy(out: &mut [u8]) -> Result<usize, ()> {
    unsafe { (*addr_of_mut!(RNG_DEV)).read_entropy(out) }
}

pub fn on_rng_irq(irq: u32) -> bool {
    unsafe {
        let dev = &*addr_of!(RNG_DEV);
        if dev.present && dev.irq == irq {
            let isr = dev.r32(REG_INTERRUPT_STATUS);
            if isr != 0 {
                dev.w32(REG_INTERRUPT_ACK, isr);
                RNG_IRQS.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
    }
    false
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

fn print_hex_u64(v: u64) {
    let hex = b"0123456789abcdef";
    let mut buf = [0u8; 8];
    for i in 0..8 {
        buf[7 - i] = hex[((v >> (i * 4)) & 0xf) as usize];
    }
    if let Ok(s) = core::str::from_utf8(&buf) {
        veltrix_uart::print(s);
    }
}
