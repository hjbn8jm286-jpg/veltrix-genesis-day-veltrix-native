//! V-SHM-backed TCP stream transport for Veltrix OS EL0 apps and `veltrix-tls`.
//! Owns both its `svc_net` socket handle and its reusable 32 KiB V-SHM transfer window,
//! cleaning both up deterministically on `Drop`.

use crate::*;

const STREAM_SHM_BYTES: usize = 32 * 1024;

pub struct VeltrixTcpStream {
    net_ep: u32,
    handle: u64,
    shm_cap: u32,
    shm_va: usize,
    shm_len: usize,
    eof: bool,
    closed: bool,
}

impl VeltrixTcpStream {
    fn alloc_shm() -> Result<(u32, usize, usize), i64> {
        let shm = shm_create(STREAM_SHM_BYTES);
        if shm < 0 {
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va <= 0 {
            let _ = cap_close(shm_cap);
            return Err(if va == 0 { E_FAULT } else { va });
        }
        Ok((shm_cap, va as usize, STREAM_SHM_BYTES))
    }

    pub fn from_existing(net_ep: u32, handle: u64) -> Result<Self, i64> {
        let (shm_cap, shm_va, shm_len) = Self::alloc_shm()?;
        Ok(Self {
            net_ep,
            handle,
            shm_cap,
            shm_va,
            shm_len,
            eof: false,
            closed: false,
        })
    }

    pub fn connect(
        net_ep: u32,
        dst_ip: [u8; 4],
        dst_port: u16,
        timeout_ms: u16,
    ) -> Result<Self, i64> {
        let handle = net_sock_create(net_ep, NET_PROTO_TCP)?;
        let rc = net_tcp_connect(net_ep, handle, dst_ip, dst_port, timeout_ms);
        if rc != E_OK {
            let _ = net_sock_close(net_ep, handle);
            return Err(rc);
        }
        match Self::from_existing(net_ep, handle) {
            Ok(s) => Ok(s),
            Err(e) => {
                let _ = net_sock_close(net_ep, handle);
                Err(e)
            }
        }
    }

    pub fn accept(
        net_ep: u32,
        listen_handle: u64,
        timeout_ms: u16,
    ) -> Result<(Self, [u8; 4], u16), i64> {
        let (ch, ip, port) = net_tcp_accept(net_ep, listen_handle, timeout_ms)?;
        match Self::from_existing(net_ep, ch) {
            Ok(s) => Ok((s, ip, port)),
            Err(e) => {
                let _ = net_sock_close(net_ep, ch);
                Err(e)
            }
        }
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn shutdown_write(&mut self) -> i64 {
        net_tcp_shutdown(self.net_ep, self.handle, NET_SHUT_WR)
    }

    pub fn raw_send_all(&mut self, data: &[u8]) -> Result<(), i64> {
        let mut off = 0usize;
        let mut again_spins = 0u32;
        while off < data.len() {
            let chunk = (data.len() - off).min(self.shm_len);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(off),
                    self.shm_va as *mut u8,
                    chunk,
                );
            }
            match net_tcp_send_shm(self.net_ep, self.handle, self.shm_cap, 0, chunk as u32, 2000) {
                Ok(0) => {
                    again_spins += 1;
                    if again_spins > 2500 {
                        return Err(E_TIMEOUT);
                    }
                    sleep_ms(2);
                }
                Ok(n) => {
                    off += n as usize;
                    again_spins = 0;
                }
                Err(E_AGAIN) | Err(E_TIMEOUT) => {
                    again_spins += 1;
                    if again_spins > 2500 {
                        return Err(E_TIMEOUT);
                    }
                    sleep_ms(2);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn raw_recv(&mut self, buf: &mut [u8], timeout_ms: u16) -> Result<usize, i64> {
        if self.eof {
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len().min(self.shm_len) as u32;
        match net_tcp_recv_shm(
            self.net_ep,
            self.handle,
            self.shm_cap,
            0,
            max_len,
            timeout_ms,
        ) {
            Ok(0) => {
                self.eof = true;
                Ok(0)
            }
            Ok(n) => {
                let take = (n as usize).min(buf.len());
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.shm_va as *const u8,
                        buf.as_mut_ptr(),
                        take,
                    );
                }
                Ok(take)
            }
            Err(e) => Err(e),
        }
    }

    pub fn close_now(mut self) {
        self.close_inner();
    }

    fn close_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = net_sock_close(self.net_ep, self.handle);
            let _ = shm_unmap(self.shm_va);
            let _ = cap_close(self.shm_cap);
        }
    }
}

impl Drop for VeltrixTcpStream {
    fn drop(&mut self) {
        self.close_inner();
    }
}

