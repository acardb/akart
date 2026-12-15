use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};

const CTL_KERN: c_int = 1;
const KERN_ARGMAX: c_int = 8;
const KERN_PROCARGS2: c_int = 49;
const PROC_PIDTBSDINFO: c_int = 3;
const PROC_PIDVNODEPATHINFO: c_int = 9;
const PROC_PIDLISTFDS: c_int = 1;
const PROC_PIDFDVNODEPATHINFO: c_int = 2;
const PROX_FDTYPE_VNODE: u32 = 1;
const S_IFCHR: u16 = 0o020000;
const MAXPATHLEN: usize = 1024;
const VNODE_PATH_OFFSET: usize = 176;
const VNODE_FDINFO_SIZE: usize = 24 + 152 + MAXPATHLEN;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [u8; 16],
    pbi_name: [u8; 32],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

extern "C" {
    fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn devname(dev: i32, mode: u16) -> *mut c_char;
    fn sysctl(
        name: *mut c_int,
        namelen: u32,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> c_int;
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub tty: String,
    pub comm: String,
    pub args: String,
    pub age: i64,
}

#[derive(Clone, Copy)]
struct ProcRaw {
    pid: i32,
    ppid: i32,
    pgid: i32,
    tty: i32,
    comm_raw: [u8; 16],
    start_sec: u64,
}

fn cstr_from_bytes(data: &[u8], start: usize) -> String {
    if start >= data.len() {
        return String::new();
    }
    let end = data[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|n| start + n)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[start..end]).to_string()
}

fn zero_bsdinfo() -> ProcBsdInfo {
    ProcBsdInfo {
        pbi_flags: 0,
        pbi_status: 0,
        pbi_xstatus: 0,
        pbi_pid: 0,
        pbi_ppid: 0,
        pbi_uid: 0,
        pbi_gid: 0,
        pbi_ruid: 0,
        pbi_rgid: 0,
        pbi_svuid: 0,
        pbi_svgid: 0,
        rfu_1: 0,
        pbi_comm: [0; 16],
        pbi_name: [0; 32],
        pbi_nfiles: 0,
        pbi_pgid: 0,
        pbi_pjobc: 0,
        e_tdev: 0,
        e_tpgid: 0,
        pbi_nice: 0,
        pbi_start_tvsec: 0,
        pbi_start_tvusec: 0,
    }
}

fn pid_bsdinfo(pid: i32) -> Option<ProcBsdInfo> {
    let mut info = zero_bsdinfo();
    let size = std::mem::size_of::<ProcBsdInfo>() as c_int;
    let got = unsafe {
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &mut info as *mut ProcBsdInfo as *mut c_void, size)
    };
    if got == size {
        Some(info)
    } else {
        None
    }
}

pub fn pid_path(pid: i32) -> String {
    let mut buf = vec![0u8; 4096];
    let got = unsafe { proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if got <= 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).to_string()
}

pub fn pid_cwd(pid: i32) -> String {
    let mut buf = vec![0u8; 2 * (152 + MAXPATHLEN)];
    let got = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDVNODEPATHINFO,
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as c_int,
        )
    };
    if got < 152 {
        return String::new();
    }
    let path = cstr_from_bytes(&buf, 152);
    if path.is_empty() {
        return String::new();
    }
    match std::fs::canonicalize(&path) {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(_) => path,
    }
}

pub fn proc_args_env(pid: i32) -> (Vec<String>, Vec<String>) {
    let mut argmax: c_int = 0;
    let mut argmax_len = std::mem::size_of::<c_int>();
    let mut mib_argmax = [CTL_KERN, KERN_ARGMAX];
    let rc = unsafe {
        sysctl(
            mib_argmax.as_mut_ptr(),
            2,
            &mut argmax as *mut c_int as *mut c_void,
            &mut argmax_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || argmax <= 0 {
        return (Vec::new(), Vec::new());
    }
    let mut buf = vec![0u8; argmax as usize];
    let mut len = buf.len();
    let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < 4 {
        return (Vec::new(), Vec::new());
    }
    buf.truncate(len);
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc < 0 {
        return (Vec::new(), Vec::new());
    }
    let mut pos = 4;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let mut args = Vec::new();
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        args.push(String::from_utf8_lossy(&buf[start..pos]).to_string());
        if pos < buf.len() {
            pos += 1;
        }
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let mut env = Vec::new();
    while pos < buf.len() {
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos > start {
            env.push(String::from_utf8_lossy(&buf[start..pos]).to_string());
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    (args, env)
}

fn raw_procs() -> Vec<ProcRaw> {
    let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    let mut pids = vec![0i32; (count as usize) + 128];
    let bytes = (pids.len() * std::mem::size_of::<i32>()) as c_int;
    let got = unsafe { proc_listallpids(pids.as_mut_ptr() as *mut c_void, bytes) };
    if got <= 0 {
        return Vec::new();
    }
    pids.truncate((got as usize).min(pids.len()));
    let mut out = Vec::new();
    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if let Some(info) = pid_bsdinfo(pid) {
            out.push(ProcRaw {
                pid,
                ppid: info.pbi_ppid as i32,
                pgid: info.pbi_pgid as i32,
                tty: info.e_tdev as i32,
                comm_raw: info.pbi_comm,
                start_sec: info.pbi_start_tvsec,
            });
        }
    }
    out.sort_by_key(|p| p.pid);
    out
}

fn raw_comm(raw: &ProcRaw) -> String {
    let end = raw
        .comm_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.comm_raw.len());
    let text = String::from_utf8_lossy(&raw.comm_raw[..end]).to_lowercase();
    let base = text.replace('\\', "/");
    let base = base.rsplit('/').next().unwrap_or("").trim().to_string();
    if base.is_empty() {
        path_comm(&pid_path(raw.pid))
    } else {
        base
    }
}

fn path_comm(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .replace('\\', "/")
}

fn tty_name(dev: i32) -> String {
    if dev <= 0 || dev == -1 {
        return String::new();
    }
    let ptr = unsafe { devname(dev, S_IFCHR) };
    if ptr.is_null() {
        return String::new();
    }
    let name = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().to_string();
    if name == "??" || name == "?" {
        String::new()
    } else {
        name
    }
}

pub fn scan_procs() -> Vec<ProcInfo> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let raws = raw_procs();
    let mut out = Vec::with_capacity(raws.len());
    for raw in raws {
        let (args, _env) = proc_args_env(raw.pid);
        let mut full_args = args.join(" ").trim().to_string();
        if full_args.is_empty() {
            full_args = pid_path(raw.pid);
        }
        let argv0_comm = args
            .first()
            .map(|a| {
                let base = a.replace('\\', "/");
                base.rsplit('/').next().unwrap_or("").trim().to_lowercase()
            })
            .unwrap_or_default();
        let comm = if argv0_comm.is_empty() { raw_comm(&raw) } else { argv0_comm };
        out.push(ProcInfo {
            pid: raw.pid,
            ppid: raw.ppid,
            pgid: raw.pgid,
            tty: tty_name(raw.tty),
            comm,
            args: full_args,
            age: (now - raw.start_sec as i64).max(0),
        });
    }
    if !out.iter().any(|p| p.pid == 1) {
        let launchd = pid_path(1);
        if !launchd.is_empty() {
            out.push(ProcInfo {
                pid: 1,
                ppid: 0,
                pgid: 0,
                tty: String::new(),
                comm: path_comm(&launchd),
                args: launchd,
                age: 0,
            });
            out.sort_by_key(|p| p.pid);
        }
    }
    out
}

pub fn open_paths(pid: i32) -> Vec<String> {
    let mut fds = vec![0u8; 1 << 20];
    let got = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr() as *mut c_void,
            fds.len() as c_int,
        )
    };
    if got <= 0 {
        return Vec::new();
    }
    let fd_size = std::mem::size_of::<ProcFdInfo>();
    let count = (got as usize) / fd_size;
    let mut out = Vec::new();
    for i in 0..count {
        let start = i * fd_size;
        let fd = ProcFdInfo {
            proc_fd: i32::from_ne_bytes([fds[start], fds[start + 1], fds[start + 2], fds[start + 3]]),
            proc_fdtype: u32::from_ne_bytes([
                fds[start + 4],
                fds[start + 5],
                fds[start + 6],
                fds[start + 7],
            ]),
        };
        if fd.proc_fdtype != PROX_FDTYPE_VNODE {
            continue;
        }
        let mut buf = vec![0u8; VNODE_FDINFO_SIZE];
        let r = unsafe {
            proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDVNODEPATHINFO,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as c_int,
            )
        };
        if r <= VNODE_PATH_OFFSET as c_int {
            continue;
        }
        let path = cstr_from_bytes(&buf, VNODE_PATH_OFFSET);
        if !path.is_empty() {
            out.push(path);
        }
    }
    out
}

pub fn proc_env(pid: i32) -> Vec<String> {
    let (_args, env) = proc_args_env(pid);
    env
}

pub fn run_cmd_timeout(cmd: &str, args: &[String], secs: u64) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    let out_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut finished = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                finished = true;
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    let out = out_handle.join().unwrap_or_default();
    let err = err_handle.join().unwrap_or_default();
    if finished {
        Some(if out.trim().is_empty() { err } else { out })
    } else {
        None
    }
}

pub fn listening_pids(pids: &[i32]) -> HashSet<i32> {
    let mut out = HashSet::new();
    if pids.is_empty() {
        return out;
    }
    let csv = pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let args = vec![
        "-nP".to_string(),
        "-p".to_string(),
        csv,
        "-iTCP".to_string(),
        "-sTCP:LISTEN".to_string(),
        "-Fp".to_string(),
    ];
    if let Some(text) = run_cmd_timeout("lsof", &args, 2) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix('p') {
                if let Ok(pid) = rest.trim().parse::<i32>() {
                    out.insert(pid);
                }
            }
        }
    }
    out
}

pub fn descendants(root: i32, procs: &[ProcInfo]) -> Vec<i32> {
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for p in procs {
        children.entry(p.ppid).or_default().push(p.pid);
    }
    let mut out = Vec::new();
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    seen.insert(root);
    while let Some(cur) = stack.pop() {
        if let Some(kids) = children.get(&cur) {
            for &child in kids.iter().rev() {
                if seen.insert(child) {
                    out.push(child);
                    stack.push(child);
                }
            }
        }
    }
    out
}
