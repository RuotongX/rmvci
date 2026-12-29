//! A simulated cable and tire-pressure ECU, driven through the PassThru
//! exports with the kind of requests Techstream sends to a Lexus IS300h (AVE30).
//!
//! The ECU grants one consecutive frame per flow control. The simulated
//! firmware behaves as measured on the real cable: it sends all consecutive
//! frames at once after the first flow control.

use core::ffi::c_ulong;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rmvci_core::codec::{frame, inner};
use rmvci_core::transport::Transport;
use rmvci_core::transport::mock::MockClock;
use rmvci_core::{Device, DeviceConfig, TransportError};
use rmvci_j2534::consts::*;
use rmvci_j2534::*;

const KEY: [u8; 8] = [0xb0, 0xcb, 0x49, 0x68, 0x07, 0x45, 0xc8, 0x7f];
const TX: [u8; 5] = [0, 0, 7, 0x50, 0x2a];
const RX: [u8; 5] = [0, 0, 7, 0x58, 0x2a];
const LATENCY: Duration = Duration::from_millis(120);
/// USB round trip measured on the real cable.
const USB: Duration = Duration::from_millis(16);
/// The shim's device slots and the environment are shared by all tests.
static SERIAL: Mutex<()> = Mutex::new(());

/// A registration request as Techstream sends it, 34 bytes, with made-up IDs.
const REGISTER: [u8; 34] = [
    0x3b, 0x0e, 0x00, 0x04, 0, 0, 0x01, 0x11, 0x11, 0x11, 0, 0, 0x02, 0x22, 0x22, 0x22, 0, 0, 0x03,
    0x33, 0x33, 0x33, 0, 0, 0x04, 0x44, 0x44, 0x44, 0, 0, 0x0f, 0xff, 0xff, 0xff,
];

#[derive(Default)]
struct Ecu {
    ids: Vec<u8>,
    buf: Vec<u8>,
    want: usize,
    sn: u8,
    /// When the frame after the last flow control may arrive.
    cts: Option<Instant>,
    out: VecDeque<(Instant, Vec<u8>)>,
    overruns: usize,
    protos: Vec<u32>,
}

impl Ecu {
    fn say(&mut self, at: Instant, body: &[u8]) {
        let mut f = vec![0x2a];
        f.extend_from_slice(body);
        f.resize(8, 0);
        self.out.push_back((at, f));
    }

    fn request(&mut self, req: &[u8]) {
        let at = Instant::now() + LATENCY;
        match req {
            [0x21, pid @ 0x0f..=0x12] => {
                let i = (*pid as usize - 0x0f) * 4;
                let id = self.ids[i..i + 4].to_vec();
                self.say(at, &[&[0x06, 0x61, *pid][..], &id].concat());
            }
            [0x3b, 0x0e, 0x00, 0x04, ids @ ..] => {
                self.ids = ids.chunks(6).take(4).flat_map(|c| c[2..].to_vec()).collect();
                self.say(at, &[0x02, 0x7b, 0x0e]);
            }
            _ => self.say(at, &[0x03, 0x7f, req[0], 0x12]),
        }
    }

    fn frame(&mut self, f: &[u8]) {
        let now = Instant::now();
        assert_eq!(f[0], 0x2a, "address byte");
        match f[1] >> 4 {
            0 => self.request(&f[2..2 + f[1] as usize]),
            1 => {
                self.want = f[2] as usize | ((f[1] & 0xf) as usize) << 8;
                self.buf = f[3..8].to_vec();
                self.sn = 1;
                self.cts = Some(now + LATENCY);
                self.say(now + LATENCY, &[0x30, 1, 20]);
            }
            2 => {
                if self.cts.is_none_or(|t| now < t) || f[1] & 0xf != self.sn {
                    // Seen at the car: no further flow control, no answer.
                    self.overruns += 1;
                    self.out.clear();
                    self.cts = None;
                    self.want = 0;
                    return;
                }
                self.buf.extend_from_slice(&f[2..]);
                self.sn = (self.sn + 1) & 0xf;
                if self.buf.len() >= self.want {
                    self.cts = None;
                    let req = self.buf[..self.want].to_vec();
                    self.request(&req);
                } else {
                    self.cts = Some(now + LATENCY);
                    self.say(now + LATENCY, &[0x30, 1, 20]);
                }
            }
            _ => {}
        }
    }

    fn due(&mut self) -> Option<Vec<u8>> {
        (self.out.front()?.0 <= Instant::now()).then(|| self.out.pop_front().unwrap().1)
    }
}

struct Cable {
    ecu: Arc<Mutex<Ecu>>,
    /// Reply bytes and when they reach the host.
    rx: VecDeque<(Instant, u8)>,
    msgs: VecDeque<(u32, Vec<u8>)>,
    /// Consecutive frames the firmware holds until the first flow control.
    held: Vec<Vec<u8>>,
}

impl Cable {
    fn reply(&mut self, inner: &[u8]) {
        let at = Instant::now() + USB;
        self.rx.extend(frame::encode_encrypted(&KEY, inner).unwrap().into_iter().map(|b| (at, b)));
    }

    fn firmware_write(&mut self, msg: &[u8]) {
        let (addr, p) = (msg[4], &msg[5..]);
        let mut ecu = self.ecu.lock().unwrap();
        if p.len() <= 6 {
            let mut f = vec![addr, p.len() as u8];
            f.extend_from_slice(p);
            f.resize(8, 0);
            return ecu.frame(&f);
        }
        let mut f = vec![addr, 0x10, p.len() as u8];
        f.extend_from_slice(&p[..5]);
        ecu.frame(&f);
        self.held = (p[5..].chunks(6).enumerate())
            .map(|(i, c)| [&[addr, 0x21 + i as u8][..], c].concat())
            .collect();
    }

    fn pump(&mut self, proto: u32) {
        let mut ecu = self.ecu.lock().unwrap();
        while let Some(f) = ecu.due() {
            let id = RX[..4].to_vec();
            if proto == 5 {
                self.msgs.push_back((0, [id, f].concat()));
                continue;
            }
            self.msgs.push_back((2, id.clone()));
            if f[1] >> 4 == 3 {
                for cf in self.held.drain(..) {
                    ecu.frame(&cf);
                }
            } else {
                let data = [&id[..], &f[..1], &f[2..2 + f[1] as usize]].concat();
                self.msgs.push_back((0x80, data));
            }
        }
    }
}

impl Transport for Cable {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        if buf == frame::encode_plain(&[]).unwrap() {
            return Ok(());
        }
        if buf == frame::encode_plain(&inner::identify()).unwrap() {
            let c = [0x0e, 0, 9, 0, 1, 0xb0, 0xcb, 0x49, 0x68, 0x07, 0x45, 0xc8, 0x7f, 0xa9];
            self.rx.extend(c.map(|b| (Instant::now(), b)));
            return Ok(());
        }
        let v = frame::decode_encrypted(&KEY, buf).unwrap();
        let len = v[0] as usize | (v[1] as usize) << 8;
        let (cmd, args) = (v[2], v[3..2 + len].to_vec());
        let proto = args.first().map_or(0, |&p| p as u32);
        match cmd {
            0x07 => self.ecu.lock().unwrap().protos.push(proto),
            0x02 => return Ok(()),
            0x0a if proto == 5 => {
                assert_eq!(&args[8..12], &TX[..4]);
                self.ecu.lock().unwrap().frame(&args[12..]);
            }
            0x0a => self.firmware_write(&args[8..]),
            0x09 => {
                self.pump(proto);
                if let Some((status, m)) = self.msgs.pop_front() {
                    let mut r = ((9 + m.len()) as u16).to_le_bytes().to_vec();
                    r.push(9);
                    r.extend_from_slice(&status.to_le_bytes());
                    r.extend_from_slice(&[0; 4]);
                    r.extend_from_slice(&m);
                    self.reply(&r);
                } else {
                    self.reply(&[2, 0, 9, 0x10]);
                }
                return Ok(());
            }
            _ => {}
        }
        self.reply(&[2, 0, cmd, 0]);
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, TransportError> {
        let Some(&(at, _)) = self.rx.front() else { return Ok(0) };
        let wait = at.saturating_duration_since(Instant::now());
        std::thread::sleep(wait.min(timeout));
        if wait > timeout {
            return Ok(0);
        }
        let n = buf.len().min(self.rx.len());
        buf.iter_mut().take(n).for_each(|b| *b = self.rx.pop_front().unwrap().1);
        Ok(n)
    }

    fn purge_rx(&mut self) -> Result<(), TransportError> {
        // Bytes still on the way cannot be purged.
        let now = Instant::now();
        self.rx.retain(|&(at, _)| at > now);
        Ok(())
    }

    fn set_modem(&mut self, _: bool, _: bool) -> Result<(), TransportError> {
        Ok(())
    }
}

fn msg(data: &[u8]) -> Box<PassthruMsg> {
    let mut m: Box<PassthruMsg> = unsafe { Box::new(std::mem::zeroed()) };
    m.protocol_id = 6;
    m.data[..data.len()].copy_from_slice(data);
    m.data_size = data.len() as u32;
    m.tx_flags = 0xc0;
    m
}

fn write(ch: c_ulong, payload: &[u8]) -> i32 {
    let (mut m, mut n) = (msg(&[&TX[..], payload].concat()), 1);
    unsafe { PassThruWriteMsgs(ch, &mut *m, &mut n, 1000) as i32 }
}

fn read(ch: c_ulong, timeout: c_ulong) -> Result<(u32, Vec<u8>), i32> {
    let (mut m, mut n) = (msg(&[]), 1);
    let rc = unsafe { PassThruReadMsgs(ch, &mut *m, &mut n, timeout) as i32 };
    if rc != 0 {
        assert_eq!(n, 0);
        return Err(rc);
    }
    Ok((m.rx_status, m.data[..m.data_size as usize].to_vec()))
}

/// The two reads Techstream makes per answer: indication, then data.
fn answer(ch: c_ulong, wait: c_ulong) -> Result<Vec<u8>, i32> {
    assert_eq!(read(ch, 1000)?, (2, RX[..4].to_vec()));
    let (status, data) = read(ch, wait)?;
    assert_eq!((status, &data[..5]), (0x80, &RX[..]));
    Ok(data[5..].to_vec())
}

fn start_filter(ch: c_ulong) -> c_ulong {
    let (mut mask, mut pat, mut flow, mut id) = (msg(&[0xff; 5]), msg(&RX), msg(&TX), 0);
    let rc = unsafe { PassThruStartMsgFilter(ch, 3, &mut *mask, &mut *pat, &mut *flow, &mut id) };
    assert_eq!(rc, 0);
    id
}

fn session(ecu: &Arc<Mutex<Ecu>>) -> (c_ulong, c_ulong, c_ulong) {
    let ecu = Arc::clone(ecu);
    _set_device_factory(Box::new(move |_| {
        let (rx, msgs, held) = Default::default();
        let cfg = DeviceConfig { clock: Arc::new(MockClock::default()), ..Default::default() };
        Device::open_transport(Cable { ecu: Arc::clone(&ecu), rx, msgs, held }, cfg)
    }));
    let (mut dev, mut ch) = (0, 0);
    unsafe {
        assert_eq!(PassThruOpen(std::ptr::null(), &mut dev), 0);
        assert_eq!(PassThruConnect(dev, 6, 0, 500_000, &mut ch), 0);
        let mut p = [(1, 500_000), (0x1f, 0), (0x1e, 1), (0x23, 65535), (42, 3)]
            .map(|(parameter, value)| SConfig { parameter, value });
        let mut l = SConfigList { num_of_params: 5, config_ptr: p.as_mut_ptr() };
        let null = std::ptr::null_mut();
        assert_eq!(PassThruIoctl(ch, SET_CONFIG as _, (&raw mut l).cast(), null), 0);
    }
    (dev, ch, start_filter(ch))
}

/// A host that reads with timeouts shorter than the USB round trip must still
/// get the answer, and must not make the driver declare the cable dead.
#[test]
fn short_read_timeouts() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let ecu = Arc::new(Mutex::new(Ecu { ids: vec![0; 16], ..Default::default() }));
    let (dev, ch, _) = session(&ecu);
    for req in [&REGISTER[..], &[0x21, 0x0f]] {
        assert_eq!(write(ch, req), 0);
        let mut got = Vec::new();
        for _ in 0..200 {
            match read(ch, 1) {
                Ok(m) => got.push(m),
                Err(rc) => assert_eq!(rc, ERR_BUFFER_EMPTY as i32),
            }
            if got.len() == 2 {
                break;
            }
        }
        assert_eq!(got.len(), 2, "answer lost");
        assert_eq!(got[1].1[5], req[0] + 0x40);
    }
    assert_eq!(PassThruClose(dev), 0);
}

#[test]
fn registration() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let old = [
        0x0a, 0xaa, 0xaa, 0xaa, 0x0b, 0xbb, 0xbb, 0xbb, 0x0c, 0xcc, 0xcc, 0xcc, 0x0d, 0xdd, 0xdd,
        0xdd,
    ];
    let ecu = Arc::new(Mutex::new(Ecu { ids: old.to_vec(), ..Default::default() }));

    // The old behaviour reproduces the log from the car: the write succeeds,
    // one start-of-message indication arrives, and then nothing.
    unsafe { std::env::set_var("RMVCI_FIRMWARE_ISOTP", "1") };
    let (dev, ch, _) = session(&ecu);
    assert_eq!(write(ch, &[0x21, 0x0f]), 0);
    assert_eq!(answer(ch, 1000).unwrap(), [0x61, 0x0f, 0x0a, 0xaa, 0xaa, 0xaa]);
    assert_eq!(write(ch, &REGISTER), 0);
    assert_eq!(answer(ch, 1500), Err(ERR_BUFFER_EMPTY as i32));
    assert_eq!(ecu.lock().unwrap().ids, old, "a dropped request must change nothing");
    assert!(ecu.lock().unwrap().overruns > 0);
    assert_eq!(PassThruClose(dev), 0);
    unsafe { std::env::remove_var("RMVCI_FIRMWARE_ISOTP") };
    ecu.lock().unwrap().overruns = 0;
    ecu.lock().unwrap().protos.clear();

    let (dev, ch, filter) = session(&ecu);
    assert_eq!(write(ch, &[0x21, 0x0f]), 0);
    assert_eq!(answer(ch, 1000).unwrap(), [0x61, 0x0f, 0x0a, 0xaa, 0xaa, 0xaa]);
    assert_eq!(ecu.lock().unwrap().protos, [6], "short requests stay on the firmware path");
    assert_eq!(write(ch, &REGISTER), 0);
    assert_eq!(answer(ch, 10_000).unwrap(), [0x7b, 0x0e]);
    assert_eq!(read(ch, 50), Err(ERR_BUFFER_EMPTY as i32));
    let new = [
        0x01, 0x11, 0x11, 0x11, 0x02, 0x22, 0x22, 0x22, 0x03, 0x33, 0x33, 0x33, 0x04, 0x44, 0x44,
        0x44,
    ];
    assert_eq!(ecu.lock().unwrap().ids, new);
    assert_eq!(ecu.lock().unwrap().overruns, 0);

    // Reading the IDs back on the same channel uses the firmware path again.
    for (i, pid) in (0x0f..=0x12).enumerate() {
        assert_eq!(write(ch, &[0x21, pid]), 0);
        assert_eq!(answer(ch, 1000).unwrap(), [&[0x61, pid][..], &new[i * 4..i * 4 + 4]].concat());
    }
    assert_eq!(ecu.lock().unwrap().protos, [6, 5, 6]);

    // Techstream's own order after a write: stop the filter, then disconnect.
    assert_eq!(write(ch, &REGISTER), 0);
    assert_eq!(answer(ch, 10_000).unwrap(), [0x7b, 0x0e]);
    assert_eq!(PassThruStopMsgFilter(ch, filter), 0);
    assert_eq!(PassThruDisconnect(ch), 0);
    assert_ne!(PassThruDisconnect(ch), 0);

    // Disconnecting right after a write must not leave a channel behind.
    let mut ch = 0;
    assert_eq!(unsafe { PassThruConnect(dev, 6, 0, 500_000, &mut ch) }, 0);
    start_filter(ch);
    assert_eq!(write(ch, &REGISTER), 0);
    assert_eq!(PassThruDisconnect(ch), 0);
    assert_eq!(PassThruClose(dev), 0);
}
