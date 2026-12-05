//! Horizon 0.3.0 — Self-developed VirtIO-Sound MMIO Audio Driver (`virtio-sound-device`, device_id = 25).
//! Probes VirtIO-MMIO slots, negotiates VirtIO 1.0 queues (controlq=0, eventq=1, txq=2, rxq=3),
//! queries `R_PCM_INFO`, configures S16_LE PCM playback/capture streams, and executes real DMA PCM TX/RX.

use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use veltrix_abi::AudioInfo;
use veltrix_gic;
use veltrix_pmm::{PhysAllocator, PAGE_SIZE};
use veltrix_timer;
use veltrix_uart;

const VIRTIO_MMIO_BASE: usize = 0x0A00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_SLOTS: usize = 32;
const VIRTIO_MMIO_IRQ_BASE: u32 = 48;

const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_DEV_SOUND: u32 = 25;

const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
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

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const STATUS_FAILED: u32 = 128;
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const QSIZE: usize = 16;

// VirtIO-Sound control commands & status codes
const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;

const VIRTIO_SND_S_OK: u32 = 0x8000;

const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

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
struct VirtioSndHdr {
    code: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndQueryInfo {
    hdr: VirtioSndHdr,
    start_id: u32,
    count: u32,
    size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndPcmInfo {
    hdr_hda_fn_nid: u32,
    features: u32,
    formats: u64,
    rates: u64,
    direction: u8,
    channels_min: u8,
    channels_max: u8,
    padding: [u8; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndPcmSetParams {
    hdr: VirtioSndHdr,
    stream_id: u32,
    buffer_bytes: u32,
    period_bytes: u32,
    features: u32,
    channels: u8,
    format: u8,
    rate: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndPcmHdr {
    hdr: VirtioSndHdr,
    stream_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndPcmXfer {
    stream_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioSndPcmStatus {
    status: u32,
    latency_bytes: u32,
}

#[derive(Clone, Copy)]
struct VqMem {
    dma_pa: usize,
    avail_idx: u16,
    last_used: u16,
}

impl VqMem {
    const fn empty() -> Self {
        Self {
            dma_pa: 0,
            avail_idx: 0,
            last_used: 0,
        }
    }
    fn desc(&self) -> *mut VirtqDesc {
        self.dma_pa as *mut VirtqDesc
    }
    fn avail(&self) -> *mut VirtqAvail {
        (self.dma_pa + 16 * QSIZE) as *mut VirtqAvail
    }
    fn used(&self) -> *mut VirtqUsed {
        (self.dma_pa + PAGE_SIZE) as *mut VirtqUsed
    }
}

struct VirtioSoundDev {
    present: bool,
    mmio_base: usize,
    irq: u32,
    streams: u32,
    tx_stream_id: u32,
    rx_stream_id: Option<u32>,
    sample_rate: u32,
    rate_code: u8,
    channels: u16,
    tx_prepared: bool,
    rx_prepared: bool,
    tx_started: bool,
    rx_started: bool,
    queues: [VqMem; 4], // 0=ctrl, 1=evt, 2=tx, 3=rx
    io_dma: usize,      // page 0 = ctrl req/resp, page 1 = tx hdr/pcm/status, page 2 = rx hdr/pcm/status
    busy: AtomicBool,
}

pub static SOUND_TX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static SOUND_RX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static SOUND_IRQS: AtomicU64 = AtomicU64::new(0);

static mut SND: VirtioSoundDev = VirtioSoundDev {
    present: false,
    mmio_base: 0,
    irq: 0,
    streams: 0,
    tx_stream_id: 0,
    rx_stream_id: None,
    sample_rate: 48_000,
    rate_code: VIRTIO_SND_PCM_RATE_48000,
    channels: 2,
    tx_prepared: false,
    rx_prepared: false,
    tx_started: false,
    rx_started: false,
    queues: [VqMem::empty(); 4],
    io_dma: 0,
    busy: AtomicBool::new(false),
};

#[inline(always)]
fn dsb_sy() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

impl VirtioSoundDev {
    #[inline]
    unsafe fn r32(&self, off: usize) -> u32 {
        read_volatile((self.mmio_base + off) as *const u32)
    }

    #[inline]
    unsafe fn w32(&self, off: usize, val: u32) {
        write_volatile((self.mmio_base + off) as *mut u32, val);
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

    unsafe fn setup_queue(&mut self, q_idx: usize) -> bool {
        self.w32(REG_QUEUE_SEL, q_idx as u32);
        dsb_sy();
        let max_n = self.r32(REG_QUEUE_NUM_MAX);
        if max_n < QSIZE as u32 {
            return false;
        }
        let Some(pa) = PhysAllocator::alloc_contiguous(2) else {
            return false;
        };
        core::ptr::write_bytes(pa as *mut u8, 0, 2 * PAGE_SIZE);
        let q = VqMem {
            dma_pa: pa,
            avail_idx: 0,
            last_used: 0,
        };
        self.w32(REG_QUEUE_NUM, QSIZE as u32);
        let d_pa = q.desc() as u64;
        let a_pa = q.avail() as u64;
        let u_pa = q.used() as u64;
        self.w32(REG_QUEUE_DESC_LOW, d_pa as u32);
        self.w32(REG_QUEUE_DESC_HIGH, (d_pa >> 32) as u32);
        self.w32(REG_QUEUE_AVAIL_LOW, a_pa as u32);
        self.w32(REG_QUEUE_AVAIL_HIGH, (a_pa >> 32) as u32);
        self.w32(REG_QUEUE_USED_LOW, u_pa as u32);
        self.w32(REG_QUEUE_USED_HIGH, (u_pa >> 32) as u32);
        dsb_sy();
        self.w32(REG_QUEUE_READY, 1);
        dsb_sy();
        self.queues[q_idx] = q;
        true
    }

    unsafe fn wait_used(&mut self, q_idx: usize, timeout_ticks: u64) -> bool {
        let q = &mut self.queues[q_idx];
        let used = q.used();
        let t0 = veltrix_timer::ticks();
        let mut spins = 0u64;
        loop {
            dsb_sy();
            let cur = read_volatile(&(*used).idx);
            if cur == q.avail_idx {
                q.last_used = cur;
                let isr = self.r32(REG_INTERRUPT_STATUS);
                if isr != 0 {
                    self.w32(REG_INTERRUPT_ACK, isr);
                }
                return true;
            }
            spins += 1;
            if (t0 > 0 && veltrix_timer::ticks().saturating_sub(t0) > timeout_ticks)
                || spins > 100_000_000
            {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    unsafe fn ctrl_cmd(&mut self, req_ptr: *const u8, req_len: u32, resp_ptr: *mut u8, resp_len: u32) -> bool {
        let q = &mut self.queues[0];
        let desc = q.desc();
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: req_ptr as u64,
                len: req_len,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: resp_ptr as u64,
                len: resp_len,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail = q.avail();
        let slot = (q.avail_idx as usize) % QSIZE;
        write_volatile(&mut (*avail).ring[slot], 0);
        dsb_sy();
        q.avail_idx = q.avail_idx.wrapping_add(1);
        write_volatile(&mut (*avail).idx, q.avail_idx);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 0);
        dsb_sy();
        self.wait_used(0, 150)
    }

    unsafe fn init_slot(&mut self, base: usize, irq: u32) -> bool {
        self.mmio_base = base;
        self.irq = irq;
        if self.r32(REG_MAGIC) != VIRTIO_MAGIC || self.r32(REG_DEVICE_ID) != VIRTIO_DEV_SOUND {
            return false;
        }
        let ver = self.r32(REG_VERSION);
        if ver != 2 {
            return false;
        }
        self.w32(REG_STATUS, 0);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dsb_sy();

        self.w32(REG_DEVICE_FEATURES_SEL, 0);
        dsb_sy();
        let _ = self.r32(REG_DEVICE_FEATURES);
        self.w32(REG_DEVICE_FEATURES_SEL, 1);
        dsb_sy();
        let feat_hi = self.r32(REG_DEVICE_FEATURES);
        self.w32(REG_DRIVER_FEATURES_SEL, 0);
        self.w32(REG_DRIVER_FEATURES, 0);
        self.w32(REG_DRIVER_FEATURES_SEL, 1);
        self.w32(REG_DRIVER_FEATURES, feat_hi & VIRTIO_F_VERSION_1_HI);
        dsb_sy();
        self.w32(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
        dsb_sy();
        if (self.r32(REG_STATUS) & STATUS_FEATURES_OK) == 0 {
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        }

        let _jacks = self.r32(REG_CONFIG);
        self.streams = self.r32(REG_CONFIG + 4);
        let Some(io_dma) = PhysAllocator::alloc_contiguous(4) else {
            self.w32(REG_STATUS, STATUS_FAILED);
            return false;
        };
        core::ptr::write_bytes(io_dma as *mut u8, 0, 4 * PAGE_SIZE);
        self.io_dma = io_dma;

        for qi in 0..4usize {
            if !self.setup_queue(qi) {
                self.w32(REG_STATUS, STATUS_FAILED);
                return false;
            }
        }

        self.w32(
            REG_STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
        dsb_sy();
        veltrix_gic::enable(irq);
        self.present = true;

        // Query PCM stream metadata (if streams > 0)
        if self.streams > 0 {
            let n = self.streams.min(8);
            let req = io_dma as *mut VirtioSndQueryInfo;
            let resp = (io_dma + 256) as *mut u8;
            write_volatile(
                req,
                VirtioSndQueryInfo {
                    hdr: VirtioSndHdr {
                        code: VIRTIO_SND_R_PCM_INFO,
                    },
                    start_id: 0,
                    count: n,
                    size: core::mem::size_of::<VirtioSndPcmInfo>() as u32,
                },
            );
            let resp_sz = 4 + n * core::mem::size_of::<VirtioSndPcmInfo>() as u32;
            core::ptr::write_bytes(resp, 0, resp_sz as usize);
            if self.ctrl_cmd(req as *const u8, core::mem::size_of::<VirtioSndQueryInfo>() as u32, resp, resp_sz) {
                let status = read_volatile(resp as *const u32);
                if status == VIRTIO_SND_S_OK {
                    let infos = resp.add(4) as *const VirtioSndPcmInfo;
                    let mut set_tx = false;
                    for si in 0..n {
                        let inf = read_volatile(infos.add(si as usize));
                        if inf.direction == 0 && !set_tx {
                            self.tx_stream_id = si;
                            set_tx = true;
                            if (inf.rates & (1u64 << VIRTIO_SND_PCM_RATE_48000)) != 0 {
                                self.sample_rate = 48_000;
                                self.rate_code = VIRTIO_SND_PCM_RATE_48000;
                            } else if (inf.rates & (1u64 << VIRTIO_SND_PCM_RATE_44100)) != 0 {
                                self.sample_rate = 44_100;
                                self.rate_code = VIRTIO_SND_PCM_RATE_44100;
                            }
                            self.channels = (inf.channels_max as u16).min(2).max(1);
                        } else if inf.direction == 1 && self.rx_stream_id.is_none() {
                            self.rx_stream_id = Some(si);
                        }
                    }
                }
            }
        }
        true
    }

    unsafe fn set_params_and_prepare(&mut self, stream_id: u32) -> bool {
        let req = self.io_dma as *mut VirtioSndPcmSetParams;
        let resp = (self.io_dma + 128) as *mut VirtioSndHdr;
        write_volatile(
            req,
            VirtioSndPcmSetParams {
                hdr: VirtioSndHdr {
                    code: VIRTIO_SND_R_PCM_SET_PARAMS,
                },
                stream_id,
                buffer_bytes: 8192,
                period_bytes: 2048,
                features: 0,
                channels: self.channels as u8,
                format: VIRTIO_SND_PCM_FMT_S16,
                rate: self.rate_code,
                padding: 0,
            },
        );
        write_volatile(resp, VirtioSndHdr { code: 0 });
        if !self.ctrl_cmd(req as *const u8, core::mem::size_of::<VirtioSndPcmSetParams>() as u32, resp as *mut u8, 4) {
            return false;
        }
        if read_volatile(&(*resp).code) != VIRTIO_SND_S_OK {
            return false;
        }
        self.pcm_hdr_cmd(VIRTIO_SND_R_PCM_PREPARE, stream_id)
    }

    unsafe fn pcm_hdr_cmd(&mut self, code: u32, stream_id: u32) -> bool {
        let req = self.io_dma as *mut VirtioSndPcmHdr;
        let resp = (self.io_dma + 128) as *mut VirtioSndHdr;
        write_volatile(
            req,
            VirtioSndPcmHdr {
                hdr: VirtioSndHdr { code },
                stream_id,
            },
        );
        write_volatile(resp, VirtioSndHdr { code: 0 });
        if !self.ctrl_cmd(req as *const u8, core::mem::size_of::<VirtioSndPcmHdr>() as u32, resp as *mut u8, 4) {
            return false;
        }
        read_volatile(&(*resp).code) == VIRTIO_SND_S_OK
    }

    unsafe fn write_pcm_locked(&mut self, pcm: &[u8]) -> Result<usize, ()> {
        if !self.tx_prepared {
            if !self.set_params_and_prepare(self.tx_stream_id) {
                return Err(());
            }
            self.tx_prepared = true;
        }
        if !self.tx_started {
            if !self.pcm_hdr_cmd(VIRTIO_SND_R_PCM_START, self.tx_stream_id) {
                return Err(());
            }
            self.tx_started = true;
        }

        let tx_base = self.io_dma + PAGE_SIZE;
        let xfer_hdr = tx_base as *mut VirtioSndPcmXfer;
        let status_ptr = (tx_base + 16) as *mut VirtioSndPcmStatus;
        let data_ptr = (tx_base + 64) as *mut u8;
        let chunk = pcm.len().min(3072);
        write_volatile(xfer_hdr, VirtioSndPcmXfer { stream_id: self.tx_stream_id });
        write_volatile(status_ptr, VirtioSndPcmStatus { status: 0, latency_bytes: 0 });
        core::ptr::copy_nonoverlapping(pcm.as_ptr(), data_ptr, chunk);

        let q = &mut self.queues[2];
        let desc = q.desc();
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: xfer_hdr as u64,
                len: 4,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: data_ptr as u64,
                len: chunk as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 2,
            },
        );
        write_volatile(
            desc.add(2),
            VirtqDesc {
                addr: status_ptr as u64,
                len: 8,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail = q.avail();
        let slot = (q.avail_idx as usize) % QSIZE;
        write_volatile(&mut (*avail).ring[slot], 0);
        dsb_sy();
        q.avail_idx = q.avail_idx.wrapping_add(1);
        write_volatile(&mut (*avail).idx, q.avail_idx);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 2);
        dsb_sy();
        if !self.wait_used(2, 150) {
            return Err(());
        }
        let st = read_volatile(status_ptr);
        if st.status != VIRTIO_SND_S_OK {
            return Err(());
        }
        SOUND_TX_BYTES.fetch_add(chunk as u64, Ordering::Relaxed);
        Ok(chunk)
    }

    unsafe fn read_pcm_locked(&mut self, out: &mut [u8]) -> Result<usize, ()> {
        let Some(rx_id) = self.rx_stream_id else {
            return Err(());
        };
        if !self.rx_prepared {
            if !self.set_params_and_prepare(rx_id) {
                return Err(());
            }
            self.rx_prepared = true;
        }
        if !self.rx_started {
            if !self.pcm_hdr_cmd(VIRTIO_SND_R_PCM_START, rx_id) {
                return Err(());
            }
            self.rx_started = true;
        }
        let rx_base = self.io_dma + 2 * PAGE_SIZE;
        let xfer_hdr = rx_base as *mut VirtioSndPcmXfer;
        let status_ptr = (rx_base + 16) as *mut VirtioSndPcmStatus;
        let data_ptr = (rx_base + 64) as *mut u8;
        let want = out.len().min(3072);
        write_volatile(xfer_hdr, VirtioSndPcmXfer { stream_id: rx_id });
        write_volatile(status_ptr, VirtioSndPcmStatus { status: 0, latency_bytes: 0 });
        core::ptr::write_bytes(data_ptr, 0, want);

        let q = &mut self.queues[3];
        let desc = q.desc();
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: xfer_hdr as u64,
                len: 4,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: data_ptr as u64,
                len: want as u32,
                flags: VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
                next: 2,
            },
        );
        write_volatile(
            desc.add(2),
            VirtqDesc {
                addr: status_ptr as u64,
                len: 8,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        );
        let avail = q.avail();
        let slot = (q.avail_idx as usize) % QSIZE;
        write_volatile(&mut (*avail).ring[slot], 0);
        dsb_sy();
        q.avail_idx = q.avail_idx.wrapping_add(1);
        write_volatile(&mut (*avail).idx, q.avail_idx);
        dsb_sy();
        self.w32(REG_QUEUE_NOTIFY, 3);
        dsb_sy();
        if !self.wait_used(3, 100) {
            return Err(());
        }
        let st = read_volatile(status_ptr);
        if st.status != VIRTIO_SND_S_OK {
            return Err(());
        }
        core::ptr::copy_nonoverlapping(data_ptr, out.as_mut_ptr(), want);
        SOUND_RX_BYTES.fetch_add(want as u64, Ordering::Relaxed);
        Ok(want)
    }
}

pub fn init_sound() -> bool {
    for slot in 0..VIRTIO_MMIO_SLOTS {
        let base = VIRTIO_MMIO_BASE + slot * VIRTIO_MMIO_STRIDE;
        let irq = VIRTIO_MMIO_IRQ_BASE + slot as u32;
        unsafe {
            let magic = read_volatile((base + REG_MAGIC) as *const u32);
            let dev_id = read_volatile((base + REG_DEVICE_ID) as *const u32);
            if magic == VIRTIO_MAGIC && dev_id == VIRTIO_DEV_SOUND {
                let s = &mut *addr_of_mut!(SND);
                if s.init_slot(base, irq) {
                    veltrix_uart::print("[virtio-snd] online mmio=");
                    print_hex(base as u64);
                    veltrix_uart::print(" irq=");
                    print_u64(irq as u64);
                    veltrix_uart::print(" streams=");
                    print_u64(s.streams as u64);
                    veltrix_uart::print(" rate=");
                    print_u64(s.sample_rate as u64);
                    veltrix_uart::print("\r\n");
                    return true;
                }
            }
        }
    }
    false
}

pub fn on_sound_irq(irq: u32) -> bool {
    unsafe {
        let s = &*addr_of!(SND);
        if s.present && s.irq == irq {
            let isr = s.r32(REG_INTERRUPT_STATUS);
            if isr != 0 {
                s.w32(REG_INTERRUPT_ACK, isr);
                SOUND_IRQS.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
    }
    false
}

pub fn is_present() -> bool {
    unsafe { (*addr_of!(SND)).present }
}

pub fn info() -> AudioInfo {
    unsafe {
        let s = &*addr_of!(SND);
        AudioInfo {
            present: if s.present { 1 } else { 0 },
            device_id: VIRTIO_DEV_SOUND,
            sample_rate: s.sample_rate,
            channels: s.channels,
            bits: 16,
            tx_bytes: SOUND_TX_BYTES.load(Ordering::Relaxed),
            rx_bytes: SOUND_RX_BYTES.load(Ordering::Relaxed),
            active: if s.tx_started || s.rx_started { 1 } else { 0 },
            _pad: 0,
        }
    }
}

pub fn ctl(op: u64) -> Result<(), ()> {
    unsafe {
        let s = &mut *addr_of_mut!(SND);
        if !s.present {
            return Err(());
        }
        veltrix_exception::preempt_disable();
        if !s.acquire() {
            veltrix_exception::preempt_enable();
            return Err(());
        }
        let ok = match op {
            veltrix_abi::AUDIO_CTL_PREPARE => {
                let a = s.set_params_and_prepare(s.tx_stream_id);
                if a {
                    s.tx_prepared = true;
                }
                a
            }
            veltrix_abi::AUDIO_CTL_START_TX => {
                if !s.tx_prepared {
                    s.tx_prepared = s.set_params_and_prepare(s.tx_stream_id);
                }
                let ok = s.tx_prepared && (s.tx_started || s.pcm_hdr_cmd(VIRTIO_SND_R_PCM_START, s.tx_stream_id));
                if ok {
                    s.tx_started = true;
                }
                ok
            }
            veltrix_abi::AUDIO_CTL_STOP_TX => {
                let ok = !s.tx_started || s.pcm_hdr_cmd(VIRTIO_SND_R_PCM_STOP, s.tx_stream_id);
                if ok {
                    s.tx_started = false;
                }
                ok
            }
            veltrix_abi::AUDIO_CTL_START_RX => {
                if let Some(rx_id) = s.rx_stream_id {
                    if !s.rx_prepared {
                        s.rx_prepared = s.set_params_and_prepare(rx_id);
                    }
                    let ok = s.rx_prepared && (s.rx_started || s.pcm_hdr_cmd(VIRTIO_SND_R_PCM_START, rx_id));
                    if ok {
                        s.rx_started = true;
                    }
                    ok
                } else {
                    false
                }
            }
            veltrix_abi::AUDIO_CTL_STOP_RX => {
                if let Some(rx_id) = s.rx_stream_id {
                    let ok = !s.rx_started || s.pcm_hdr_cmd(VIRTIO_SND_R_PCM_STOP, rx_id);
                    if ok {
                        s.rx_started = false;
                    }
                    ok
                } else {
                    false
                }
            }
            _ => false,
        };
        s.release();
        veltrix_exception::preempt_enable();
        if ok { Ok(()) } else { Err(()) }
    }
}

pub fn write_pcm(pcm: &[u8]) -> Result<usize, ()> {
    if pcm.is_empty() {
        return Ok(0);
    }
    unsafe {
        let s = &mut *addr_of_mut!(SND);
        if !s.present {
            return Err(());
        }
        veltrix_exception::preempt_disable();
        if !s.acquire() {
            veltrix_exception::preempt_enable();
            return Err(());
        }
        let mut off = 0usize;
        while off < pcm.len() {
            let take = (pcm.len() - off).min(3072);
            match s.write_pcm_locked(&pcm[off..off + take]) {
                Ok(n) => off += n,
                Err(()) => {
                    s.release();
                    veltrix_exception::preempt_enable();
                    return if off > 0 { Ok(off) } else { Err(()) };
                }
            }
        }
        s.release();
        veltrix_exception::preempt_enable();
        Ok(off)
    }
}

pub fn read_pcm(out: &mut [u8]) -> Result<usize, ()> {
    if out.is_empty() {
        return Ok(0);
    }
    unsafe {
        let s = &mut *addr_of_mut!(SND);
        if !s.present {
            return Err(());
        }
        veltrix_exception::preempt_disable();
        if !s.acquire() {
            veltrix_exception::preempt_enable();
            return Err(());
        }
        let res = s.read_pcm_locked(out);
        s.release();
        veltrix_exception::preempt_enable();
        res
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
