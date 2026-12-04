//! Veltrix OS — Self-developed VirtIO 1.0 MMIO Input Driver (`virtio-keyboard-device`, `virtio-tablet-device`, `virtio-mouse-device`).
//! Supports Modern VirtIO 1.0 MMIO (v2) and Legacy (v1) across QEMU `virt` VirtIO-MMIO slots (`device_id = 18`).

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};
use veltrix_abi::{
    InputEvent, INPUT_DEV_KEYBOARD, INPUT_DEV_MOUSE, INPUT_DEV_TABLET, INPUT_DEV_UNKNOWN,
};
use veltrix_exception::{irq_restore, irq_save};
use veltrix_gic;
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_timer;
use veltrix_uart;

const VIRTIO_MMIO_BASE: usize = 0x0A00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;
const VIRTIO_MMIO_IRQ_BASE: u32 = 48;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_DEV_INPUT: u32 = 18;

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
const REG_CONFIG: usize = 0x100;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const VIRTIO_F_VERSION_1_HIGH: u32 = 1 << 0;

const VIRTQ_DESC_F_WRITE: u16 = 2;
const QSIZE: usize = 32;
const MAX_INPUT_DEVS: usize = 4;
const EVENT_RING_CAP: usize = 256;

const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
const EV_KEY: u8 = 0x01;
const EV_REL: u8 = 0x02;
const EV_ABS: u8 = 0x03;

pub static INPUT_EVENTS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static INPUT_IRQS: AtomicU64 = AtomicU64::new(0);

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

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioInputEvent {
    ev_type: u16,
    code: u16,
    value: i32,
}

#[inline]
fn dsb_sy() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

struct EventRing {
    buf: [InputEvent; EVENT_RING_CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl EventRing {
    const fn new() -> Self {
        const EMPTY: InputEvent = InputEvent::empty();
        Self {
            buf: [EMPTY; EVENT_RING_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, ev: InputEvent) {
        if self.count >= EVENT_RING_CAP {
            self.head = (self.head + 1) % EVENT_RING_CAP;
            self.count -= 1;
        }
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) % EVENT_RING_CAP;
        self.count += 1;
        INPUT_EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    fn pop(&mut self) -> Option<InputEvent> {
        if self.count == 0 {
            return None;
        }
        let ev = self.buf[self.head];
        self.head = (self.head + 1) % EVENT_RING_CAP;
        self.count -= 1;
        Some(ev)
    }
}

struct VirtioInputDev {
    present: bool,
    dev_kind: u16,
    version: u32,
    mmio_base: usize,
    irq: u32,
    desc_pa: usize,
    avail_pa: usize,
    used_pa: usize,
    buf_pa: usize,
    last_used: u16,
}

impl VirtioInputDev {
    const fn empty() -> Self {
        Self {
            present: false,
            dev_kind: INPUT_DEV_UNKNOWN,
            version: 0,
            mmio_base: 0,
            irq: 0,
            desc_pa: 0,
            avail_pa: 0,
            used_pa: 0,
            buf_pa: 0,
            last_used: 0,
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

    unsafe fn probe_kind(&self) -> u16 {
        let cfg = self.mmio_base + REG_CONFIG;
        // Check EV_ABS -> Tablet
        write_volatile((cfg + 0) as *mut u8, VIRTIO_INPUT_CFG_EV_BITS);
        write_volatile((cfg + 1) as *mut u8, EV_ABS);
        dsb_sy();
        if read_volatile((cfg + 2) as *const u8) > 0 {
            return INPUT_DEV_TABLET;
        }
        // Check EV_REL -> Mouse
        write_volatile((cfg + 0) as *mut u8, VIRTIO_INPUT_CFG_EV_BITS);
        write_volatile((cfg + 1) as *mut u8, EV_REL);
        dsb_sy();
        if read_volatile((cfg + 2) as *const u8) > 0 {
            return INPUT_DEV_MOUSE;
        }
        // Check EV_KEY -> Keyboard
        write_volatile((cfg + 0) as *mut u8, VIRTIO_INPUT_CFG_EV_BITS);
        write_volatile((cfg + 1) as *mut u8, EV_KEY);
        dsb_sy();
        if read_volatile((cfg + 2) as *const u8) > 0 {
            return INPUT_DEV_KEYBOARD;
        }
        INPUT_DEV_UNKNOWN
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

        self.dev_kind = self.probe_kind();

        // Setup queue 0 (`eventq`)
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

        // Pre-populate all QSIZE descriptors in `eventq`
        let descs = desc_pa as *mut VirtqDesc;
        let avail = &mut *(avail_pa as *mut VirtqAvail);
        for i in 0..QSIZE {
            write_volatile(
                descs.add(i),
                VirtqDesc {
                    addr: (buf_pa + i * 8) as u64,
                    len: 8,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            write_volatile(&mut avail.ring[i], i as u16);
        }
        dsb_sy();
        write_volatile(&mut avail.idx, QSIZE as u16);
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

        veltrix_gic::enable(irq);
        self.present = true;
        true
    }

    unsafe fn drain_used(&mut self, ring: &mut EventRing) {
        if !self.present {
            return;
        }
        let used = &*(self.used_pa as *const VirtqUsed);
        let avail = &mut *(self.avail_pa as *mut VirtqAvail);
        let mut recycled = 0u16;
        let now_ms = veltrix_timer::uptime_ms();

        loop {
            dsb_sy();
            let uidx = read_volatile(&used.idx);
            if self.last_used == uidx {
                break;
            }
            let elem = read_volatile(&used.ring[(self.last_used as usize) % QSIZE]);
            self.last_used = self.last_used.wrapping_add(1);
            let did = (elem.id as usize) % QSIZE;

            if elem.len >= 8 {
                let raw = read_volatile((self.buf_pa + did * 8) as *const VirtioInputEvent);
                ring.push(InputEvent {
                    dev_kind: self.dev_kind,
                    ev_type: raw.ev_type,
                    code: raw.code,
                    _pad: 0,
                    value: raw.value,
                    timestamp_ms: now_ms,
                });
            }

            let cur_a = read_volatile(&avail.idx);
            write_volatile(&mut avail.ring[(cur_a as usize) % QSIZE], did as u16);
            dsb_sy();
            write_volatile(&mut avail.idx, cur_a.wrapping_add(1));
            recycled = recycled.wrapping_add(1);
        }
        if recycled > 0 {
            dsb_sy();
            self.w32(REG_QUEUE_NOTIFY, 0);
        }
    }
}

struct InputManager {
    devs: [VirtioInputDev; MAX_INPUT_DEVS],
    count: usize,
    ring: EventRing,
}

impl InputManager {
    const fn new() -> Self {
        const EMPTY_DEV: VirtioInputDev = VirtioInputDev::empty();
        Self {
            devs: [EMPTY_DEV; MAX_INPUT_DEVS],
            count: 0,
            ring: EventRing::new(),
        }
    }
}

static mut INPUT_MGR: InputManager = InputManager::new();

pub fn init_input() -> usize {
    let mut found = 0usize;
    unsafe {
        let mgr = &mut *addr_of_mut!(INPUT_MGR);
        mgr.count = 0;
        for slot in 0..VIRTIO_MMIO_SLOTS {
            let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
            let irq = VIRTIO_MMIO_IRQ_BASE + slot as u32;
            let magic = read_volatile((base + REG_MAGIC) as *const u32);
            let dev_id = read_volatile((base + REG_DEVICE_ID) as *const u32);
            if magic == VIRTIO_MAGIC && dev_id == VIRTIO_DEV_INPUT {
                if found >= MAX_INPUT_DEVS {
                    break;
                }
                if mgr.devs[found].init_slot(base, irq) {
                    let kname = match mgr.devs[found].dev_kind {
                        INPUT_DEV_KEYBOARD => "keyboard",
                        INPUT_DEV_TABLET => "tablet",
                        INPUT_DEV_MOUSE => "mouse",
                        _ => "unknown",
                    };
                    veltrix_uart::print("[virtio-input] dev=");
                    print_u64(found as u64);
                    veltrix_uart::print(" kind=");
                    veltrix_uart::print(kname);
                    veltrix_uart::print(" mmio=0x");
                    print_hex_u64(base as u64);
                    veltrix_uart::print(" irq=");
                    print_u64(irq as u64);
                    veltrix_uart::print("\r\n");
                    found += 1;
                }
            }
        }
        mgr.count = found;
    }
    if found == 0 {
        veltrix_uart::print("[virtio-input] no VirtIO-MMIO input devices attached\r\n");
    }
    found
}

pub fn on_input_irq(irq: u32) -> bool {
    unsafe {
        let mgr = &mut *addr_of_mut!(INPUT_MGR);
        for i in 0..mgr.count {
            if mgr.devs[i].present && mgr.devs[i].irq == irq {
                let isr = mgr.devs[i].r32(REG_INTERRUPT_STATUS);
                if isr != 0 {
                    mgr.devs[i].w32(REG_INTERRUPT_ACK, isr);
                    INPUT_IRQS.fetch_add(1, Ordering::Relaxed);
                }
                mgr.devs[i].drain_used(&mut mgr.ring);
                return true;
            }
        }
    }
    false
}

pub fn poll_events(out: &mut [InputEvent]) -> usize {
    let daif = irq_save();
    let mut n = 0usize;
    unsafe {
        let mgr = &mut *addr_of_mut!(INPUT_MGR);
        for i in 0..mgr.count {
            mgr.devs[i].drain_used(&mut mgr.ring);
        }
        while n < out.len() {
            if let Some(ev) = mgr.ring.pop() {
                out[n] = ev;
                n += 1;
            } else {
                break;
            }
        }
    }
    irq_restore(daif);
    n
}

pub fn device_count() -> usize {
    unsafe { (*addr_of!(INPUT_MGR)).count }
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
