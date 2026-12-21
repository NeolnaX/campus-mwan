use std::ffi::CString;
use std::mem;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{ProbeMode, WanConfig};

const LOSS_WINDOW_SIZE: usize = 20;

#[derive(Clone, Debug)]
pub struct HealthUpdate {
    pub slot: u32,
    pub up: bool,
    pub state_changed: bool,
    pub rtt_us: u32,
    pub loss_pct: f64,
}

#[derive(Clone, Debug)]
pub struct HealthStateMachine {
    is_up: bool,
    consec_fail: u32,
    consec_ok: u32,
    down_count: u32,
    up_count: u32,
    ewma_rtt_us: u32,
    window: [bool; LOSS_WINDOW_SIZE],
    window_idx: usize,
    window_len: usize,
}

impl HealthStateMachine {
    pub fn new(initial_up: bool, down_count: u32, up_count: u32) -> Self {
        Self {
            is_up: initial_up,
            consec_fail: 0,
            consec_ok: 0,
            down_count: down_count.max(1),
            up_count: up_count.max(1),
            ewma_rtt_us: 0,
            window: [true; LOSS_WINDOW_SIZE],
            window_idx: 0,
            window_len: 0,
        }
    }

    /// Records one probe outcome; returns `true` if `is_up` transitioned.
    pub fn record(&mut self, ok: bool, rtt_us: u32) -> bool {
        self.window[self.window_idx] = ok;
        self.window_idx = (self.window_idx + 1) % LOSS_WINDOW_SIZE;
        if self.window_len < LOSS_WINDOW_SIZE {
            self.window_len += 1;
        }

        let prev = self.is_up;
        if ok {
            self.consec_fail = 0;
            self.consec_ok = self.consec_ok.saturating_add(1);
            if rtt_us > 0 {
                if self.ewma_rtt_us == 0 {
                    self.ewma_rtt_us = rtt_us;
                } else {
                    // alpha = 0.25 EWMA smoothing
                    self.ewma_rtt_us = ((self.ewma_rtt_us as u64 * 3 + rtt_us as u64) / 4) as u32;
                }
            }
            if !self.is_up && self.consec_ok >= self.up_count {
                self.is_up = true;
            }
        } else {
            self.consec_ok = 0;
            self.consec_fail = self.consec_fail.saturating_add(1);
            if self.is_up && self.consec_fail >= self.down_count {
                self.is_up = false;
            }
        }

        self.is_up != prev
    }

    pub fn is_up(&self) -> bool {
        self.is_up
    }

    pub fn rtt_us(&self) -> u32 {
        self.ewma_rtt_us
    }

    pub fn loss_pct(&self) -> f64 {
        if self.window_len == 0 {
            return 0.0;
        }
        let fails = self.window[..self.window_len]
            .iter()
            .filter(|&&ok| !ok)
            .count();
        (fails as f64) * 100.0 / (self.window_len as f64)
    }
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(target_os = "linux")]
fn bind_socket_to_wan(fd: libc::c_int, dev: &str, fwmark: u32) -> bool {
    if !dev.is_empty() {
        if let Ok(cdev) = CString::new(dev) {
            let ret = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    cdev.as_ptr() as *const libc::c_void,
                    cdev.as_bytes_with_nul().len() as libc::socklen_t,
                )
            };
            if ret < 0 {
                return false;
            }
        }
    }
    if fwmark != 0 {
        let mark = fwmark as libc::c_uint;
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const libc::c_uint) as *const libc::c_void,
                mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn bind_socket_to_wan(_fd: i32, _dev: &str, _fwmark: u32) -> bool {
    false
}

fn parse_ip_port(target: &str, default_port: u16) -> Option<(Ipv4Addr, u16)> {
    let trimmed = target.trim();
    if let Some((ip_s, port_s)) = trimmed.rsplit_once(':') {
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let port: u16 = port_s.parse().ok()?;
        Some((ip, port))
    } else {
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        Some((ip, default_port))
    }
}

fn parse_http_target(target: &str) -> Option<(Ipv4Addr, u16, String)> {
    let stripped = target
        .trim()
        .strip_prefix("http://")
        .unwrap_or(target.trim());
    let (authority, path) = match stripped.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (stripped, "/".to_string()),
    };
    let (ip, port) = parse_ip_port(authority, 80)?;
    Some((ip, port, path))
}

#[cfg(target_os = "linux")]
fn probe_tcp(dev: &str, fwmark: u32, target: &str, timeout_ms: u64) -> Option<u32> {
    let (ip, port) = parse_ip_port(target, 80)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }

    let result = (|| {
        if !bind_socket_to_wan(fd, dev, fwmark) {
            return None;
        }
        let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = port.to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        };

        let start = Instant::now();
        let rc = unsafe {
            libc::connect(
                fd,
                (&sa as *const libc::sockaddr_in) as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return Some(start.elapsed().as_micros().max(1) as u32);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err != libc::EINPROGRESS {
            return None;
        }

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms.min(i32::MAX as u64) as libc::c_int) };
        if pr <= 0 {
            return None;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        let gr = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int) as *mut libc::c_void,
                &mut len,
            )
        };
        if gr == 0 && so_err == 0 {
            Some(start.elapsed().as_micros().max(1) as u32)
        } else {
            None
        }
    })();

    unsafe {
        libc::close(fd);
    }
    result
}

#[cfg(target_os = "linux")]
fn probe_http(dev: &str, fwmark: u32, target: &str, timeout_ms: u64) -> Option<u32> {
    let (ip, port, path) = parse_http_target(target)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }

    let result = (|| {
        if !bind_socket_to_wan(fd, dev, fwmark) {
            return None;
        }
        let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = port.to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        };

        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let rc = unsafe {
            libc::connect(
                fd,
                (&sa as *const libc::sockaddr_in) as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::EINPROGRESS {
                return None;
            }
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as libc::c_int;
            if rem <= 0 {
                return None;
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            if unsafe { libc::poll(&mut pfd, 1, rem) } <= 0 {
                return None;
            }
            let mut so_err: libc::c_int = 0;
            let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
            let gr = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut so_err as *mut libc::c_int) as *mut libc::c_void,
                    &mut len,
                )
            };
            if gr != 0 || so_err != 0 {
                return None;
            }
        }

        let req = format!(
            "HEAD {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: campus-mwan/0.1\r\nConnection: close\r\n\r\n"
        );
        let sent = unsafe {
            libc::send(
                fd,
                req.as_ptr() as *const libc::c_void,
                req.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent <= 0 {
            return None;
        }

        let rem = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as libc::c_int;
        if rem <= 0 {
            return None;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, rem) } <= 0 {
            return None;
        }

        let mut buf = [0u8; 128];
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 12 {
            return None;
        }
        let head = std::str::from_utf8(&buf[..n as usize]).ok()?;
        let code_str = head.split_whitespace().nth(1)?;
        let code: u16 = code_str.parse().ok()?;
        if (200..400).contains(&code) {
            Some(start.elapsed().as_micros().max(1) as u32)
        } else {
            None
        }
    })();

    unsafe {
        libc::close(fd);
    }
    result
}

#[cfg(target_os = "linux")]
fn probe_icmp(
    dev: &str,
    fwmark: u32,
    target: &str,
    ident: u16,
    seq: u16,
    timeout_ms: u64,
) -> Option<u32> {
    let (ip, _) = parse_ip_port(target, 0)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return None;
    }

    let result = (|| {
        if !bind_socket_to_wan(fd, dev, fwmark) {
            return None;
        }
        let mut pkt = [0u8; 16];
        pkt[0] = 8; // Echo Request
        pkt[1] = 0; // Code 0
        pkt[4..6].copy_from_slice(&ident.to_be_bytes());
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..16].copy_from_slice(b"CMWAN001");
        let csum = internet_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());

        let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        };

        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let sent = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                (&sa as *const libc::sockaddr_in) as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return None;
        }

        let mut recv_buf = [0u8; 256];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let rem = deadline.saturating_duration_since(now).as_millis() as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, rem.max(1)) };
            if pr <= 0 {
                return None;
            }

            let mut from: libc::sockaddr_in = unsafe { mem::zeroed() };
            let mut from_len = mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    recv_buf.as_mut_ptr() as *mut libc::c_void,
                    recv_buf.len(),
                    0,
                    (&mut from as *mut libc::sockaddr_in) as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n < 28 {
                continue;
            }
            let ihl = ((recv_buf[0] & 0x0f) as usize) * 4;
            if ihl < 20 || (n as usize) < ihl + 8 {
                continue;
            }
            let src_ip = Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr));
            if src_ip != ip {
                continue;
            }
            let icmp = &recv_buf[ihl..n as usize];
            let reply_type = icmp[0];
            let reply_id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if reply_type == 0 && reply_id == ident && reply_seq == seq {
                return Some(start.elapsed().as_micros().max(1) as u32);
            }
        }
    })();

    unsafe {
        libc::close(fd);
    }
    result
}

#[cfg(not(target_os = "linux"))]
fn probe_tcp(_dev: &str, _fwmark: u32, _target: &str, _timeout_ms: u64) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
fn probe_http(_dev: &str, _fwmark: u32, _target: &str, _timeout_ms: u64) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
fn probe_icmp(
    _dev: &str,
    _fwmark: u32,
    _target: &str,
    _ident: u16,
    _seq: u16,
    _timeout_ms: u64,
) -> Option<u32> {
    None
}

fn probe_wan_once(wan: &WanConfig, ident: u16, seq: u16) -> (bool, u32) {
    if wan.probe_mode == ProbeMode::None || wan.targets.is_empty() {
        return (true, 0);
    }
    let n = wan.targets.len();
    let start_idx = (seq as usize) % n;
    for offset in 0..n {
        let target = &wan.targets[(start_idx + offset) % n];
        let rtt = match wan.probe_mode {
            ProbeMode::Tcp => probe_tcp(&wan.dev, wan.fwmark, target, wan.timeout_ms),
            ProbeMode::Http => probe_http(&wan.dev, wan.fwmark, target, wan.timeout_ms),
            ProbeMode::Icmp => probe_icmp(&wan.dev, wan.fwmark, target, ident, seq, wan.timeout_ms),
            ProbeMode::None => Some(0),
        };
        if let Some(us) = rtt {
            return (true, us);
        }
    }
    (false, 0)
}

pub struct ProberManager {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl ProberManager {
    pub fn start(
        wans: &[WanConfig],
        initial_up: &[bool],
        tx: mpsc::Sender<HealthUpdate>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        let pid_base = (std::process::id() & 0x07FF) as u16;

        for (idx, wan) in wans.iter().cloned().enumerate() {
            if !wan.enabled || wan.probe_mode == ProbeMode::None || wan.targets.is_empty() {
                continue;
            }
            let init_up = initial_up.get(idx).copied().unwrap_or(true);
            let stop_c = Arc::clone(&stop);
            let tx_c = tx.clone();
            let ident = (pid_base << 5) | ((wan.slot as u16) & 0x1F);

            let handle = thread::spawn(move || {
                let mut sm = HealthStateMachine::new(init_up, wan.down_count, wan.up_count);
                let mut seq: u16 = 1;
                let interval = Duration::from_millis(wan.interval_ms);

                while !stop_c.load(Ordering::Relaxed) {
                    let tick_start = Instant::now();
                    let (ok, rtt_us) = probe_wan_once(&wan, ident, seq);
                    seq = seq.wrapping_add(1);
                    let changed = sm.record(ok, rtt_us);

                    let _ = tx_c.send(HealthUpdate {
                        slot: wan.slot,
                        up: sm.is_up(),
                        state_changed: changed,
                        rtt_us: sm.rtt_us(),
                        loss_pct: sm.loss_pct(),
                    });

                    let elapsed = tick_start.elapsed();
                    let mut rem = interval.saturating_sub(elapsed);
                    while rem > Duration::ZERO && !stop_c.load(Ordering::Relaxed) {
                        let nap = rem.min(Duration::from_millis(100));
                        thread::sleep(nap);
                        rem = rem.saturating_sub(nap);
                    }
                }
            });
            handles.push(handle);
        }

        Self { stop, handles }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for ProberManager {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_hysteresis_prevents_flapping() {
        let mut sm = HealthStateMachine::new(true, 3, 2);
        assert!(sm.is_up());

        // 2 consecutive failures must NOT trigger DOWN when down_count=3
        assert!(!sm.record(false, 0));
        assert!(sm.is_up());
        assert!(!sm.record(false, 0));
        assert!(sm.is_up());

        // Single success resets consecutive failure counter
        assert!(!sm.record(true, 10_000));
        assert!(sm.is_up());
        assert_eq!(sm.rtt_us(), 10_000);

        // 3 consecutive failures -> DOWN
        assert!(!sm.record(false, 0));
        assert!(!sm.record(false, 0));
        assert!(sm.record(false, 0));
        assert!(!sm.is_up());

        // 1 success must NOT trigger UP when up_count=2
        assert!(!sm.record(true, 20_000));
        assert!(!sm.is_up());

        // 2nd consecutive success -> UP
        assert!(sm.record(true, 20_000));
        assert!(sm.is_up());
    }

    #[test]
    fn sliding_window_loss_and_ewma_rtt() {
        let mut sm = HealthStateMachine::new(true, 5, 2);
        sm.record(true, 10_000);
        assert_eq!(sm.rtt_us(), 10_000);
        sm.record(true, 14_000);
        // (10000*3 + 14000) / 4 = 11000
        assert_eq!(sm.rtt_us(), 11_000);
        sm.record(false, 0);
        sm.record(false, 0);
        assert!((sm.loss_pct() - 50.0).abs() < 0.01);
    }

    #[test]
    fn icmp_checksum_validates_rfc1071() {
        let mut pkt = [0u8; 16];
        pkt[0] = 8;
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        pkt[8..16].copy_from_slice(b"CMWAN001");
        let csum = internet_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        // Checksum over packet including valid checksum yields 0
        assert_eq!(internet_checksum(&pkt), 0);
    }

    #[test]
    fn parses_http_targets() {
        assert_eq!(
            parse_http_target("http://203.0.113.50:8080/health"),
            Some((Ipv4Addr::new(203, 0, 113, 50), 8080, "/health".to_string()))
        );
        assert_eq!(
            parse_http_target("203.0.113.50"),
            Some((Ipv4Addr::new(203, 0, 113, 50), 80, "/".to_string()))
        );
    }
}
