//! Awakening 0.1.0 — Self-developed VirtIO 1.0 MMIO Network Device Driver (`virtio-net-device`).
//! Minimal kernel DMA driver exposing raw Ethernet II frame TX/RX to isolated EL0 `svc_net` via capability syscalls.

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
const VIRTIO_DEV_NET: u32 = 1;

const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_GUEST_PAGE_SIZE: usize = 0x028; // legacy v1 only
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_ALIGN: usize = 0x03C; // legacy v1 only
const REG_QUEUE_PFN: usize = 0x040; // legacy v1 only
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
const REG_CONFIG: usize = 0x100;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
const VIRTIO_F_VERSION_1_HIGH: u32 = 1 << 0; // bit 32

const VIRTQ_DESC_F_WRITE: u16 = 2;

const RX_QSIZE: usize = 16;
const TX_QSIZE: usize = 16;
const BUF_STRIDE: usize = 2048;
const VIRTIO_NET_HDR_LEN: usize = 12; // modern VirtIO 1.0 net header
pub const MAX_FRAME_LEN: usize = 1518;

pub static NET_TX_PACKETS: AtomicU64 = AtomicU64::new(0);
pub static NET_RX_PACKETS: AtomicU64 = AtomicU64::new(0);
pub static NET_TX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static NET_RX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static NET_IRQS: AtomicU64 = AtomicU64::new(0);
pub static NET_RESETS: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail<const N: usize> {
    flags: u16,
    idx: u16,
    ring: [u16; N],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed<const N: usize> {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; N],
    avail_event: u16,
}

#[inline]
fn dsb_sy() {
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NetDeviceInfo {
    pub mmio_base: usize,
    pub irq: u32,
    pub mac: [u8; 6],
    pub link_up: bool,
}

struct VirtioNetDev {
    present: bool,
    version: u32,
    hdr_len: usize,
    mmio_base: usize,
    irq: u32,
    mac: [u8; 6],
    // Queue 0: RX
    rx_desc_pa: usize,
    rx_avail_pa: usize,
    rx_used_pa: usize,
    rx_bufs_pa: usize, // RX_QSIZE * BUF_STRIDE (32 KiB)
    rx_last_used: u16,
    // Queue 1: TX
    tx_desc_pa: usize,
    tx_avail_pa: usize,
    tx_used_pa: usize,
    tx_buf_pa: usize, // 4 KiB page
    tx_last_used: u16,
    busy: AtomicBool,
}

impl VirtioNetDev {
    const fn empty() -> Self {
        Self {
            present: false,
            version: 0,
            hdr_len: VIRTIO_NET_HDR_LEN,
            mmio_base: 0,
            irq: 0,
            mac: [0; 6],
            rx_desc_pa: 0,
            rx_avail_pa: 0,
            rx_used_pa: 0,
            rx_bufs_pa: 0,
            rx_last_used: 0,
            tx_desc_pa: 0,
            tx_avail_pa: 0,
            tx_used_pa: 0,
            tx_buf_pa: 0,
            tx_last_used: 0,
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

    #[inline]
    unsafe fn r8(&self, off: usize) -> u8 {
        read_volatile((self.mmio_base + off) as *const u8)
    }

    unsafe fn setup_queue(
        &self,
        qidx: u32,
        qsize: usize,
    ) -> Option<(usize, usize, usize)> {
        self.w32(REG_QUEUE_SEL, qidx);
        dsb_sy();
        let max = self.r32(REG_QUEUE_NUM_MAX) as usize;
        if max < qsize {
            return None;
        }
        if self.version == 1 {
            // Legacy VirtIO-MMIO v1: contiguous 2-page ring (desc @ +0, avail @ +16*N, used @ +PAGE_SIZE)
            let ring_pa = PhysAllocator::alloc_contiguous(2)?;
            core::ptr::write_bytes(ring_pa as *mut u8, 0, 2 * PAGE_SIZE);
            self.w32(REG_QUEUE_NUM, qsize as u32);
            self.w32(REG_QUEUE_ALIGN, PAGE_SIZE as u32);
            self.w32(REG_QUEUE_PFN, (ring_pa / PAGE_SIZE) as u32);
            dsb_sy();
            Some((ring_pa, ring_pa + 16 * qsize, ring_pa + PAGE_SIZE))
        } else {
            let desc_pa = PhysAllocator::alloc()?;
            let avail_pa = PhysAllocator::alloc()?;
            let used_pa = PhysAllocator::alloc()?;
            core::ptr::write_bytes(desc_pa as *mut u8, 0, PAGE_SIZE);
            core::ptr::write_bytes(avail_pa as *mut u8, 0, PAGE_SIZE);
            core::ptr::write_bytes(used_pa as *mut u8, 0, PAGE_SIZE);

            self.w32(REG_QUEUE_NUM, qsize as u32);
            self.w32(REG_QUEUE_DESC_LOW, desc_pa as u32);
            self.w32(REG_QUEUE_DESC_HIGH, (desc_pa as u64 >> 32) as u32);
            self.w32(REG_QUEUE_DRIVER_LOW, avail_pa as u32);
            self.w32(REG_QUEUE_DRIVER_HIGH, (avail_pa as u64 >> 32) as u32);
            self.w32(REG_QUEUE_DEVICE_LOW, used_pa as u32);
            self.w32(REG_QUEUE_DEVICE_HIGH, (used_pa as u64 >> 32) as u32);
            dsb_sy();
            self.w32(REG_QUEUE_READY, 1);
            dsb_sy();
            Some((desc_pa, avail_pa, used_pa))
        }
    }

    unsafe fn init_slot(&mut self, base: usize, irq: u32) -> bool {
        self.mmio_base = base;
        self.irq = irq;
        let ver = self.r32(REG_VERSION);
        if ver != 1 && ver != 2 {
            return false;
        }
        self.version = ver;
        // Legacy VirtIO-Net without MRG_RXBUF uses 10-byte header; Modern VirtIO 1.0 uses 12-byte header.
        self.hdr_len = if ver == 1 { 10 } else { 12 };

        // Reset -> ACKNOWLEDGE -> DRIVER
        self.w32(REG_STATUS, 0);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE);
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dsb_sy();

        if ver == 1 {
            self.w32(REG_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
            dsb_sy();
        }

        // Feature negotiation: request MAC + STATUS (+ VERSION_1 on v2) only
        self.w32(REG_DEVICE_FEATURES_SEL, 0);
        dsb_sy();
        let f_lo = self.r32(REG_DEVICE_FEATURES);
        self.w32(REG_DEVICE_FEATURES_SEL, 1);
        dsb_sy();
        let f_hi = self.r32(REG_DEVICE_FEATURES);

        let drv_lo = f_lo & (VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS);
        let drv_hi = if ver == 2 { f_hi & VIRTIO_F_VERSION_1_HIGH } else { 0 };
        self.w32(REG_DRIVER_FEATURES_SEL, 0);
        self.w32(REG_DRIVER_FEATURES, drv_lo);
        self.w32(REG_DRIVER_FEATURES_SEL, 1);
        self.w32(REG_DRIVER_FEATURES, drv_hi);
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

        // Read hardware MAC from config space
        for i in 0..6 {
            self.mac[i] = self.r8(REG_CONFIG + i);
        }

        // Setup Queue 0 (RX) and Queue 1 (TX)
        let Some((rxd, rxa, rxu)) = self.setup_queue(0, RX_QSIZE) else {
            return false;
        };
        let Some((txd, txa, txu)) = self.setup_queue(1, TX_QSIZE) else {
            return false;
        };
        let rx_pages = (RX_QSIZE * BUF_STRIDE + PAGE_SIZE - 1) / PAGE_SIZE;
        let Some(rx_bufs) = PhysAllocator::alloc_contiguous(rx_pages) else {
            return false;
        };
        let Some(tx_buf) = PhysAllocator::alloc() else {
            return false;
        };
        core::ptr::write_bytes(rx_bufs as *mut u8, 0, rx_pages * PAGE_SIZE);
        core::ptr::write_bytes(tx_buf as *mut u8, 0, PAGE_SIZE);

        self.rx_desc_pa = rxd;
        self.rx_avail_pa = rxa;
        self.rx_used_pa = rxu;
        self.rx_bufs_pa = rx_bufs;
        self.rx_last_used = 0;

        self.tx_desc_pa = txd;
        self.tx_avail_pa = txa;
        self.tx_used_pa = txu;
        self.tx_buf_pa = tx_buf;
        self.tx_last_used = 0;

        // Pre-populate all RX descriptors so device can immediately DMA incoming Ethernet frames
        let descs = self.rx_desc_pa as *mut VirtqDesc;
        let avail = &mut *(self.rx_avail_pa as *mut VirtqAvail<RX_QSIZE>);
        for i in 0..RX_QSIZE {
            write_volatile(
                descs.add(i),
                VirtqDesc {
                    addr: (self.rx_bufs_pa + i * BUF_STRIDE) as u64,
                    len: BUF_STRIDE as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            write_volatile(&mut avail.ring[i], i as u16);
        }
        dsb_sy();
        write_volatile(&mut avail.idx, RX_QSIZE as u16);
        dsb_sy();

        // Mark DRIVER_OK and notify RX queue
        let ok_status = if ver == 2 {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK
        } else {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK
        };
        self.w32(REG_STATUS, ok_status);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        veltrix_gic::enable(irq);
        self.present = true;
        true
    }

    unsafe fn tx_frame(&mut self, frame: &[u8]) -> Result<usize, ()> {
        if !self.present || frame.len() < 14 || frame.len() > MAX_FRAME_LEN {
            return Err(());
        }
        veltrix_exception::preempt_disable();
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            veltrix_exception::preempt_enable();
            return Err(());
        }

        // Write zeroed VirtioNetHdr (10B legacy / 12B modern) followed by raw Ethernet frame
        let hlen = self.hdr_len;
        let buf = self.tx_buf_pa as *mut u8;
        core::ptr::write_bytes(buf, 0, hlen);
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buf.add(hlen), frame.len());

        let descs = self.tx_desc_pa as *mut VirtqDesc;
        write_volatile(
            descs.add(0),
            VirtqDesc {
                addr: self.tx_buf_pa as u64,
                len: (hlen + frame.len()) as u32,
                flags: 0,
                next: 0,
            },
        );
        let avail = &mut *(self.tx_avail_pa as *mut VirtqAvail<TX_QSIZE>);
        let aidx = read_volatile(&avail.idx);
        write_volatile(&mut avail.ring[(aidx as usize) % TX_QSIZE], 0);
        dsb_sy();
        write_volatile(&mut avail.idx, aidx.wrapping_add(1));
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 1);
        dsb_sy();

        let used = &*(self.tx_used_pa as *const VirtqUsed<TX_QSIZE>);
        let expected = self.tx_last_used.wrapping_add(1);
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
        self.tx_last_used = expected;

        let isr = self.r32(REG_INTERRUPT_STATUS);
        if isr != 0 {
            self.w32(REG_INTERRUPT_ACK, isr);
        }

        NET_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
        NET_TX_BYTES.fetch_add(frame.len() as u64, Ordering::Relaxed);
        self.busy.store(false, Ordering::Release);
        veltrix_exception::preempt_enable();
        Ok(frame.len())
    }

    unsafe fn rx_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        if !self.present {
            return None;
        }
        let used = &*(self.rx_used_pa as *const VirtqUsed<RX_QSIZE>);
        dsb_sy();
        let uidx = read_volatile(&used.idx);
        if uidx == self.rx_last_used {
            return None;
        }
        let elem = read_volatile(&used.ring[(self.rx_last_used as usize) % RX_QSIZE]);
        self.rx_last_used = self.rx_last_used.wrapping_add(1);

        let desc_id = (elem.id as usize) % RX_QSIZE;
        let total_len = (elem.len as usize).min(BUF_STRIDE);
        let hlen = self.hdr_len;
        let copied = if total_len > hlen {
            let payload_len = (total_len - hlen).min(out.len());
            let src = (self.rx_bufs_pa + desc_id * BUF_STRIDE + hlen) as *const u8;
            core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), payload_len);
            NET_RX_PACKETS.fetch_add(1, Ordering::Relaxed);
            NET_RX_BYTES.fetch_add(payload_len as u64, Ordering::Relaxed);
            Some(payload_len)
        } else {
            None
        };

        // Re-post buffer to RX avail ring immediately
        let avail = &mut *(self.rx_avail_pa as *mut VirtqAvail<RX_QSIZE>);
        let aidx = read_volatile(&avail.idx);
        write_volatile(&mut avail.ring[(aidx as usize) % RX_QSIZE], desc_id as u16);
        dsb_sy();
        write_volatile(&mut avail.idx, aidx.wrapping_add(1));
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        copied
    }

    /// Re-initialize the VirtIO-Net MMIO device in place, reusing existing DMA pages (0 PMM leaks).
    /// Used by EL0 `svc_net` to recover from TX hangs or RX ring stalls.
    unsafe fn reset_device(&mut self) -> bool {
        if !self.present || self.rx_desc_pa == 0 || self.tx_desc_pa == 0 {
            return false;
        }
        veltrix_exception::preempt_disable();
        // Take exclusive ownership of device registers (force-claim if TX hung)
        let _ = self.busy.swap(true, Ordering::Acquire);
        let ver = self.version;

        // Hard reset -> ACKNOWLEDGE -> DRIVER
        self.w32(REG_STATUS, 0);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE);
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dsb_sy();

        if ver == 1 {
            self.w32(REG_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
            dsb_sy();
        }

        // Re-negotiate features
        self.w32(REG_DEVICE_FEATURES_SEL, 0);
        dsb_sy();
        let f_lo = self.r32(REG_DEVICE_FEATURES);
        self.w32(REG_DEVICE_FEATURES_SEL, 1);
        dsb_sy();
        let f_hi = self.r32(REG_DEVICE_FEATURES);

        let drv_lo = f_lo & (VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS);
        let drv_hi = if ver == 2 { f_hi & VIRTIO_F_VERSION_1_HIGH } else { 0 };
        self.w32(REG_DRIVER_FEATURES_SEL, 0);
        self.w32(REG_DRIVER_FEATURES, drv_lo);
        self.w32(REG_DRIVER_FEATURES_SEL, 1);
        self.w32(REG_DRIVER_FEATURES, drv_hi);
        dsb_sy();

        if ver == 2 {
            self.w32(
                REG_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
            );
            dsb_sy();
            if (self.r32(REG_STATUS) & STATUS_FEATURES_OK) == 0 {
                self.w32(REG_STATUS, 0);
                self.busy.store(false, Ordering::Release);
                veltrix_exception::preempt_enable();
                return false;
            }
        }

        // Zero existing ring pages and re-program queues 0 (RX) & 1 (TX)
        let reprogram = |qidx: u32, qsize: usize, d: usize, a: usize, u: usize| {
            self.w32(REG_QUEUE_SEL, qidx);
            dsb_sy();
            if ver == 1 {
                core::ptr::write_bytes(d as *mut u8, 0, 2 * PAGE_SIZE);
                self.w32(REG_QUEUE_NUM, qsize as u32);
                self.w32(REG_QUEUE_ALIGN, PAGE_SIZE as u32);
                self.w32(REG_QUEUE_PFN, (d / PAGE_SIZE) as u32);
            } else {
                core::ptr::write_bytes(d as *mut u8, 0, PAGE_SIZE);
                core::ptr::write_bytes(a as *mut u8, 0, PAGE_SIZE);
                core::ptr::write_bytes(u as *mut u8, 0, PAGE_SIZE);
                self.w32(REG_QUEUE_NUM, qsize as u32);
                self.w32(REG_QUEUE_DESC_LOW, d as u32);
                self.w32(REG_QUEUE_DESC_HIGH, (d as u64 >> 32) as u32);
                self.w32(REG_QUEUE_DRIVER_LOW, a as u32);
                self.w32(REG_QUEUE_DRIVER_HIGH, (a as u64 >> 32) as u32);
                self.w32(REG_QUEUE_DEVICE_LOW, u as u32);
                self.w32(REG_QUEUE_DEVICE_HIGH, (u as u64 >> 32) as u32);
                dsb_sy();
                self.w32(REG_QUEUE_READY, 1);
            }
            dsb_sy();
        };

        reprogram(0, RX_QSIZE, self.rx_desc_pa, self.rx_avail_pa, self.rx_used_pa);
        reprogram(1, TX_QSIZE, self.tx_desc_pa, self.tx_avail_pa, self.tx_used_pa);
        self.rx_last_used = 0;
        self.tx_last_used = 0;

        let descs = self.rx_desc_pa as *mut VirtqDesc;
        let avail = &mut *(self.rx_avail_pa as *mut VirtqAvail<RX_QSIZE>);
        for i in 0..RX_QSIZE {
            write_volatile(
                descs.add(i),
                VirtqDesc {
                    addr: (self.rx_bufs_pa + i * BUF_STRIDE) as u64,
                    len: BUF_STRIDE as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            write_volatile(&mut avail.ring[i], i as u16);
        }
        dsb_sy();
        write_volatile(&mut avail.idx, RX_QSIZE as u16);
        dsb_sy();

        let ok_status = if ver == 2 {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK
        } else {
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK
        };
        self.w32(REG_STATUS, ok_status);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();

        NET_RESETS.fetch_add(1, Ordering::Relaxed);
        self.busy.store(false, Ordering::Release);
        veltrix_exception::preempt_enable();
        true
    }
}

static mut NET_DEV: VirtioNetDev = VirtioNetDev::empty();

pub fn init_net() -> bool {
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
        let irq = VIRTIO_MMIO_IRQ_BASE + slot as u32;
        unsafe {
            let magic = read_volatile((base + REG_MAGIC) as *const u32);
            let dev_id = read_volatile((base + REG_DEVICE_ID) as *const u32);
            if magic == VIRTIO_MAGIC && dev_id == VIRTIO_DEV_NET {
                let dev = &mut *addr_of_mut!(NET_DEV);
                if dev.init_slot(base, irq) {
                    veltrix_uart::print("[virtio-net] dev=0 mmio=0x");
                    print_hex_u64(base as u64);
                    veltrix_uart::print(" irq=");
                    print_u64(irq as u64);
                    veltrix_uart::print(" mac=");
                    for b in 0..6 {
                        if b > 0 {
                            veltrix_uart::print(":");
                        }
                        print_hex_u8(dev.mac[b]);
                    }
                    veltrix_uart::print("\r\n");
                    return true;
                }
            }
        }
    }
    veltrix_uart::print("[virtio-net] no VirtIO-MMIO network device attached\r\n");
    false
}

pub fn on_net_irq(irq: u32) -> bool {
    unsafe {
        let dev = &*addr_of!(NET_DEV);
        if dev.present && dev.irq == irq {
            let isr = dev.r32(REG_INTERRUPT_STATUS);
            if isr != 0 {
                dev.w32(REG_INTERRUPT_ACK, isr);
                NET_IRQS.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
    }
    false
}

pub fn is_present() -> bool {
    unsafe { (*addr_of!(NET_DEV)).present }
}

pub fn net_info() -> Option<NetDeviceInfo> {
    unsafe {
        let dev = &*addr_of!(NET_DEV);
        if !dev.present {
            return None;
        }
        Some(NetDeviceInfo {
            mmio_base: dev.mmio_base,
            irq: dev.irq,
            mac: dev.mac,
            link_up: true,
        })
    }
}

pub fn tx_frame(frame: &[u8]) -> Result<usize, ()> {
    unsafe { (*addr_of_mut!(NET_DEV)).tx_frame(frame) }
}

pub fn rx_frame(out: &mut [u8]) -> Option<usize> {
    unsafe { (*addr_of_mut!(NET_DEV)).rx_frame(out) }
}

pub fn reset_net() -> bool {
    unsafe { (*addr_of_mut!(NET_DEV)).reset_device() }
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

fn print_hex_u8(v: u8) {
    let hex = b"0123456789abcdef";
    let buf = [hex[(v >> 4) as usize], hex[(v & 0xf) as usize]];
    if let Ok(s) = core::str::from_utf8(&buf) {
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
