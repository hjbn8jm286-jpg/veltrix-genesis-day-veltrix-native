#![no_std]

//! V-Lens Entity 0.0.3 VOS `no_std` inline IPC protocol.
//!
//! Extends Dialogue 0.0.2 with Entity registration, agent spawn hash report,
//! plugin allowlist probe, and cross-entity task delegate report.
//! Unimplemented VOS surfaces (native audio, Federation TLS, admin bind, live
//! native-dev shell) MUST fail closed with DENIED / UNSUPPORTED.

pub const TAG: u64 = 0x564c_454e_5300_0003;
pub const SIZE: usize = 48;
pub const VERSION: [u8; 3] = [0, 0, 3];

pub const OP_HELLO: u32 = 1;
pub const OP_CAPS: u32 = 2;
pub const OP_STATUS: u32 = 3;
pub const OP_STOP: u32 = 4; // DENIED: no kernel admin principal binding
pub const OP_ENTITY_REGISTER: u32 = 5;
pub const OP_AGENT_SPAWN: u32 = 6;
pub const OP_PLUGIN_PROBE: u32 = 7;
pub const OP_TASK_DELEGATE: u32 = 8;
pub const OP_TASK_REPORT: u32 = 9;
pub const OP_EVENT_POST: u32 = 10;

// Explicit UNIMPLEMENTED_IN_VOS — never return simulated OK.
pub const OP_VOICE_OPEN: u32 = 11;
pub const OP_FED_RELAY: u32 = 12;
pub const OP_ADMIN_BIND: u32 = 13;
pub const OP_NATIVE_DEV: u32 = 14; // host sandbox only until VOS process API lands

pub const CAP_HELLO: u64 = 1 << 0;
pub const CAP_STATUS: u64 = 1 << 1;
pub const CAP_ENTITY_REGISTER: u64 = 1 << 2;
pub const CAP_AGENT_SPAWN: u64 = 1 << 3;
pub const CAP_PLUGIN_PROBE: u64 = 1 << 4;
pub const CAP_TASK_DELEGATE: u64 = 1 << 5;
pub const CAP_TASK_REPORT: u64 = 1 << 6;
pub const CAP_EVENT_POST: u64 = 1 << 7;
pub const CAPABILITIES: u64 = CAP_HELLO
    | CAP_STATUS
    | CAP_ENTITY_REGISTER
    | CAP_AGENT_SPAWN
    | CAP_PLUGIN_PROBE
    | CAP_TASK_DELEGATE
    | CAP_TASK_REPORT
    | CAP_EVENT_POST;

pub const OK: i32 = 0;
pub const UNSUPPORTED: i32 = -1;
pub const INVALID: i32 = -2;
pub const DENIED: i32 = -4;
pub const FULL: i32 = -12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub id: u64,
    pub op: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
}

pub fn encode_request(id: u64, op: u32, arg0: u64, arg1: u64, arg2: u64) -> [u8; SIZE] {
    let mut data = [0u8; SIZE];
    data[..4].copy_from_slice(b"VLNS");
    data[4..7].copy_from_slice(&VERSION);
    data[7] = 0;
    data[8..16].copy_from_slice(&id.to_le_bytes());
    data[16..20].copy_from_slice(&op.to_le_bytes());
    data[24..32].copy_from_slice(&arg0.to_le_bytes());
    data[32..40].copy_from_slice(&arg1.to_le_bytes());
    data[40..48].copy_from_slice(&arg2.to_le_bytes());
    data
}

pub fn parse_request(data: &[u8]) -> Result<Frame, i32> {
    if data.len() != SIZE || data[..4] != *b"VLNS" || data[4..7] != VERSION {
        return Err(INVALID);
    }
    if data[7] != 0 || data[20..24] != [0, 0, 0, 0] {
        return Err(INVALID);
    }
    Ok(Frame {
        id: u64::from_le_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]),
        op: u32::from_le_bytes([data[16], data[17], data[18], data[19]]),
        arg0: u64::from_le_bytes([
            data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
        ]),
        arg1: u64::from_le_bytes([
            data[32], data[33], data[34], data[35], data[36], data[37], data[38], data[39],
        ]),
        arg2: u64::from_le_bytes([
            data[40], data[41], data[42], data[43], data[44], data[45], data[46], data[47],
        ]),
    })
}

pub fn encode_reply(req: Frame, status: i32, out0: u64, out1: u64, out2: u64) -> [u8; SIZE] {
    let mut data = [0u8; SIZE];
    data[..4].copy_from_slice(b"VLNS");
    data[4..7].copy_from_slice(&VERSION);
    data[7] = 1;
    data[8..16].copy_from_slice(&req.id.to_le_bytes());
    data[16..20].copy_from_slice(&req.op.to_le_bytes());
    data[20..24].copy_from_slice(&status.to_le_bytes());
    data[24..32].copy_from_slice(&out0.to_le_bytes());
    data[32..40].copy_from_slice(&out1.to_le_bytes());
    data[40..48].copy_from_slice(&out2.to_le_bytes());
    data
}

pub fn parse_reply(data: &[u8]) -> Result<(Frame, i32), i32> {
    if data.len() != SIZE || data[..4] != *b"VLNS" || data[4..7] != VERSION || data[7] != 1 {
        return Err(INVALID);
    }
    let status = i32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let frame = Frame {
        id: u64::from_le_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]),
        op: u32::from_le_bytes([data[16], data[17], data[18], data[19]]),
        arg0: u64::from_le_bytes([
            data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
        ]),
        arg1: u64::from_le_bytes([
            data[32], data[33], data[34], data[35], data[36], data[37], data[38], data[39],
        ]),
        arg2: u64::from_le_bytes([
            data[40], data[41], data[42], data[43], data[44], data[45], data[46], data[47],
        ]),
    };
    Ok((frame, status))
}

pub const MAX_ENTITIES: usize = 8;

#[derive(Clone, Copy)]
pub struct EntitySlot {
    pub active: bool,
    pub owner_pid: u32,
    pub entity_hash: u64,
    pub agents: u64,
    pub plugins: u64,
    pub tasks: u64,
    pub events: u64,
}

impl EntitySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: 0,
            entity_hash: 0,
            agents: 0,
            plugins: 0,
            tasks: 0,
            events: 0,
        }
    }
}

pub struct ServiceState {
    pub entities: [EntitySlot; MAX_ENTITIES],
    pub handled: u64,
    pub event_seq: u64,
}

impl ServiceState {
    pub const fn new() -> Self {
        Self {
            entities: [EntitySlot::empty(); MAX_ENTITIES],
            handled: 0,
            event_seq: 0,
        }
    }

    fn find_by_pid(&mut self, pid: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_ENTITIES {
            if self.entities[i].active && self.entities[i].owner_pid == pid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn handle(&mut self, req: Frame, sender_pid: u32, uptime_ms: u64) -> [u8; SIZE] {
        self.handled = self.handled.saturating_add(1);
        match req.op {
            OP_HELLO | OP_CAPS => encode_reply(req, OK, CAPABILITIES, 0, 0),
            OP_STATUS => {
                let mut active = 0u64;
                let mut i = 0;
                while i < MAX_ENTITIES {
                    if self.entities[i].active {
                        active += 1;
                    }
                    i += 1;
                }
                encode_reply(req, OK, uptime_ms, self.handled, active)
            }
            OP_STOP => encode_reply(req, DENIED, 0, 0, 0),
            OP_VOICE_OPEN | OP_FED_RELAY | OP_ADMIN_BIND | OP_NATIVE_DEV => {
                encode_reply(req, UNSUPPORTED, 0, 0, 0)
            }
            OP_ENTITY_REGISTER => {
                if sender_pid == 0 {
                    return encode_reply(req, DENIED, 0, 0, 0);
                }
                if let Some(idx) = self.find_by_pid(sender_pid) {
                    self.entities[idx].entity_hash = req.arg0;
                    return encode_reply(req, OK, idx as u64, sender_pid as u64, 0);
                }
                let mut i = 0;
                while i < MAX_ENTITIES {
                    if !self.entities[i].active {
                        self.entities[i] = EntitySlot {
                            active: true,
                            owner_pid: sender_pid,
                            entity_hash: req.arg0,
                            agents: 0,
                            plugins: 0,
                            tasks: 0,
                            events: 0,
                        };
                        return encode_reply(req, OK, i as u64, sender_pid as u64, 0);
                    }
                    i += 1;
                }
                encode_reply(req, FULL, 0, 0, 0)
            }
            OP_AGENT_SPAWN => match self.find_by_pid(sender_pid) {
                Some(idx) => {
                    self.entities[idx].agents = self.entities[idx].agents.saturating_add(1);
                    encode_reply(req, OK, self.entities[idx].agents, req.arg0, req.arg1)
                }
                None => encode_reply(req, DENIED, 0, 0, 0),
            },
            OP_PLUGIN_PROBE => match self.find_by_pid(sender_pid) {
                Some(idx) => {
                    self.entities[idx].plugins = self.entities[idx].plugins.saturating_add(1);
                    encode_reply(req, OK, req.arg0, self.entities[idx].plugins, 0)
                }
                None => encode_reply(req, DENIED, 0, 0, 0),
            },
            OP_TASK_DELEGATE => match self.find_by_pid(sender_pid) {
                Some(idx) => {
                    self.entities[idx].tasks = self.entities[idx].tasks.saturating_add(1);
                    encode_reply(req, OK, req.arg0, req.arg1, self.entities[idx].tasks)
                }
                None => encode_reply(req, DENIED, 0, 0, 0),
            },
            OP_TASK_REPORT => match self.find_by_pid(sender_pid) {
                Some(idx) => encode_reply(req, OK, req.arg0, req.arg1, self.entities[idx].tasks),
                None => encode_reply(req, DENIED, 0, 0, 0),
            },
            OP_EVENT_POST => match self.find_by_pid(sender_pid) {
                Some(idx) => {
                    self.event_seq = self.event_seq.saturating_add(1);
                    self.entities[idx].events = self.entities[idx].events.saturating_add(1);
                    encode_reply(req, OK, self.event_seq, self.entities[idx].events, req.arg0)
                }
                None => encode_reply(req, DENIED, 0, 0, 0),
            },
            _ => encode_reply(req, UNSUPPORTED, 0, 0, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_replay_rejection() {
        let req_bytes = encode_request(7, OP_ENTITY_REGISTER, 0xE117, 0, 0);
        let parsed = parse_request(&req_bytes).expect("valid request");
        assert_eq!(parsed.id, 7);
        assert_eq!(parsed.op, OP_ENTITY_REGISTER);
        let rep = encode_reply(parsed, OK, 0, 9, 0);
        assert_eq!(parse_request(&rep), Err(INVALID));
        let (rf, status) = parse_reply(&rep).expect("valid reply");
        assert_eq!(status, OK);
        assert_eq!(rf.arg1, 9);
    }

    #[test]
    fn unimplemented_vos_interfaces_fail_closed() {
        let mut st = ServiceState::new();
        for op in [OP_VOICE_OPEN, OP_FED_RELAY, OP_ADMIN_BIND, OP_NATIVE_DEV] {
            let req = parse_request(&encode_request(1, op, 0, 0, 0)).unwrap();
            let (_, status) = parse_reply(&st.handle(req, 10, 100)).unwrap();
            assert_eq!(status, UNSUPPORTED);
        }
        let stop = parse_request(&encode_request(2, OP_STOP, 0, 0, 0)).unwrap();
        assert_eq!(parse_reply(&st.handle(stop, 10, 100)).unwrap().1, DENIED);
    }

    #[test]
    fn entity_lifecycle_requires_registered_pid() {
        let mut st = ServiceState::new();
        let spawn = parse_request(&encode_request(3, OP_AGENT_SPAWN, 1, 2, 0)).unwrap();
        assert_eq!(parse_reply(&st.handle(spawn, 42, 1)).unwrap().1, DENIED);

        let reg = parse_request(&encode_request(4, OP_ENTITY_REGISTER, 0xABC, 0, 0)).unwrap();
        assert_eq!(parse_reply(&st.handle(reg, 42, 2)).unwrap().1, OK);

        let spawn2 = parse_request(&encode_request(5, OP_AGENT_SPAWN, 11, 22, 0)).unwrap();
        let (rf, st2) = parse_reply(&st.handle(spawn2, 42, 3)).unwrap();
        assert_eq!(st2, OK);
        assert_eq!(rf.arg0, 1);

        let del = parse_request(&encode_request(6, OP_TASK_DELEGATE, 99, 88, 0)).unwrap();
        let (rf2, st3) = parse_reply(&st.handle(del, 42, 4)).unwrap();
        assert_eq!(st3, OK);
        assert_eq!(rf2.arg2, 1);
    }

    #[test]
    fn version_mismatch_rejected() {
        let mut bad = encode_request(1, OP_HELLO, 0, 0, 0);
        bad[6] = 2; // Dialogue 0.0.2 version suffix
        assert_eq!(parse_request(&bad), Err(INVALID));
    }
}
