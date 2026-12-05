//! Live system inspection: processes, their network connections, and memory maps.
//!
//! This module is DYNAMIC analysis: it looks at running processes. It never
//! runs the file under analysis itself. The process you inspect was started
//! by you, at your own risk (run unknown samples in a VM!).
//!
//! Implemented for Windows (Win32 API) and Linux (/proc). The Linux path is
//! what the test screenshots were made with.

use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
    /// parent process id, 0 when the OS did not say
    pub ppid: u32,
    /// full command line, empty when the OS did not give one
    pub cmdline: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct NetConn {
    pub pid: u32,
    pub process: String,
    pub protocol: String, // TCP / UDP / TCP6 / UDP6
    pub local: String,
    pub remote: String,
    pub state: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct MemRegion {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub name: String,
}

// ------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::collections::HashMap;

    pub fn processes() -> Vec<ProcessInfo> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let Ok(pid) = name.parse::<u32>() else { continue };
                let comm = std::fs::read_to_string(e.path().join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let path = std::fs::read_link(e.path().join("exe"))
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let cmdline = std::fs::read(e.path().join("cmdline"))
                    .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                    .unwrap_or_default();
                let ppid = std::fs::read_to_string(e.path().join("stat"))
                    .ok()
                    .and_then(|s| s.rsplit_once(')').map(|(_, rest)| rest.to_string()))
                    .and_then(|rest| rest.split_whitespace().nth(1).and_then(|x| x.parse::<u32>().ok()))
                    .unwrap_or(0);
                out.push(ProcessInfo { pid, name: comm, path, ppid, cmdline });
            }
        }
        out.sort_by_key(|p| p.pid);
        out
    }

    fn inode_pids() -> HashMap<u64, u32> {
        // socket inode -> pid, from /proc/*/fd symlinks
        let mut map = HashMap::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
                if let Ok(fds) = std::fs::read_dir(e.path().join("fd")) {
                    for fd in fds.flatten() {
                        if let Ok(link) = std::fs::read_link(fd.path()) {
                            let s = link.to_string_lossy();
                            if let Some(inner) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                                if let Ok(ino) = inner.parse::<u64>() {
                                    map.insert(ino, pid);
                                }
                            }
                        }
                    }
                }
            }
        }
        map
    }

    fn hex_ip(h: &str, v6: bool) -> String {
        if v6 {
            // 32 hex chars, little-endian 32-bit words
            let Ok(mut b) = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())).collect::<Result<Vec<u8>, String>>() else {
                return h.to_string();
            };
            for w in 0..4 {
                b[w * 4..w * 4 + 4].reverse();
            }
            let a: [u8; 16] = b.try_into().unwrap_or([0; 16]);
            std::net::Ipv6Addr::from(a).to_string()
        } else {
            let Ok(v) = u32::from_str_radix(h, 16) else { return h.to_string() };
            std::net::Ipv4Addr::from(v.to_le_bytes()).to_string()
        }
    }

    fn tcp_state(code: &str) -> &'static str {
        match code {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "04" => "FIN_WAIT1",
            "05" => "FIN_WAIT2",
            "06" => "TIME_WAIT",
            "07" => "CLOSE",
            "08" => "CLOSE_WAIT",
            "09" => "LAST_ACK",
            "0A" => "LISTEN",
            "0B" => "CLOSING",
            _ => "UNKNOWN",
        }
    }

    fn parse_net_file(path: &str, proto: &str, v6: bool, inodes: &HashMap<u64, u32>, names: &HashMap<u32, String>, out: &mut Vec<NetConn>) {
        let Ok(text) = std::fs::read_to_string(path) else { return };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let (la, ra, st, ino) = (f[1], f[2], f[3], f[9]);
            let split = |a: &str| -> (String, String) {
                let mut it = a.split(':');
                let ip = hex_ip(it.next().unwrap_or(""), v6);
                let port = u16::from_str_radix(it.next().unwrap_or("0"), 16).unwrap_or(0);
                (ip, port.to_string())
            };
            let (lip, lport) = split(la);
            let (rip, rport) = split(ra);
            let Ok(inode) = ino.parse::<u64>() else { continue };
            let pid = inodes.get(&inode).copied().unwrap_or(0);
            let state = if proto.starts_with("TCP") { tcp_state(st).to_string() } else { "-".to_string() };
            out.push(NetConn {
                pid,
                process: names.get(&pid).cloned().unwrap_or_else(|| if pid == 0 { "?".into() } else { format!("pid {pid}") }),
                protocol: proto.to_string(),
                local: format!("{lip}:{lport}"),
                remote: format!("{rip}:{rport}"),
                state,
            });
        }
    }

    pub fn connections() -> Vec<NetConn> {
        let procs = processes();
        let names: HashMap<u32, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();
        let inodes = inode_pids();
        let mut out = Vec::new();
        parse_net_file("/proc/net/tcp", "TCP", false, &inodes, &names, &mut out);
        parse_net_file("/proc/net/tcp6", "TCP6", true, &inodes, &names, &mut out);
        parse_net_file("/proc/net/udp", "UDP", false, &inodes, &names, &mut out);
        parse_net_file("/proc/net/udp6", "UDP6", true, &inodes, &names, &mut out);
        out
    }

    pub fn memory_map(pid: u32) -> Vec<MemRegion> {
        let mut out = Vec::new();
        if let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
            for line in text.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.is_empty() {
                    continue;
                }
                let mut it = f[0].split('-');
                let (Ok(start), Ok(end)) = (
                    u64::from_str_radix(it.next().unwrap_or("0"), 16),
                    u64::from_str_radix(it.next().unwrap_or("0"), 16),
                ) else { continue };
                out.push(MemRegion {
                    start,
                    end,
                    perms: f.get(1).copied().unwrap_or("").to_string(),
                    name: f.get(5).copied().unwrap_or("").to_string(),
                });
            }
        }
        out
    }

    /// Read bytes from a process memory region (needs ptrace permission).
    pub fn read_memory(pid: u32, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let f = format!("/proc/{pid}/mem");
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(&f).map_err(|e| format!("cannot open {f}: {e} (need ptrace permission)"))?;
        file.seek(SeekFrom::Start(addr)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; len.min(1 << 20)];
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        buf.truncate(n);
        Ok(buf)
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

    pub fn processes() -> Vec<ProcessInfo> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
                    let name = String::from_utf16_lossy(&e.szExeFile[..len]);
                    out.push(ProcessInfo { pid: e.th32ProcessID, name, path: String::new(), ppid: e.th32ParentProcessID, cmdline: String::new() });
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out.sort_by_key(|p| p.pid);
        out
    }

    fn v4(a: u32, port: u16) -> (String, String) {
        (Ipv4Addr::from(a.to_le_bytes()).to_string(), u16::from_be(port).to_string())
    }

    pub fn connections() -> Vec<NetConn> {
        let procs = processes();
        let names: HashMap<u32, String> = procs.iter().map(|p| (p.pid, p.name.clone())).collect();
        let pname = |pid: u32| names.get(&pid).cloned().unwrap_or_else(|| format!("pid {pid}"));
        let mut out = Vec::new();
        unsafe {
            // TCP v4
            let mut size = 0u32;
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0);
            if size > 0 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                    let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(t.table.as_ptr() as *const MIB_TCPROW_OWNER_PID, t.dwNumEntries as usize);
                    for r in rows {
                        let (lip, lport) = v4(r.dwLocalAddr, (r.dwLocalPort & 0xffff) as u16);
                        let (rip, rport) = v4(r.dwRemoteAddr, (r.dwRemotePort & 0xffff) as u16);
                        let state = match r.dwState {
                            1 => "CLOSED", 2 => "LISTEN", 3 => "SYN_SENT", 4 => "SYN_RECV",
                            5 => "ESTABLISHED", 6 => "FIN_WAIT1", 7 => "FIN_WAIT2", 8 => "CLOSE_WAIT",
                            9 => "CLOSING", 10 => "LAST_ACK", 11 => "TIME_WAIT", _ => "?",
                        };
                        out.push(NetConn {
                            pid: r.dwOwningPid,
                            process: pname(r.dwOwningPid),
                            protocol: "TCP".into(),
                            local: format!("{lip}:{lport}"),
                            remote: format!("{rip}:{rport}"),
                            state: state.into(),
                        });
                    }
                }
            }
            // TCP v6
            let mut size = 0u32;
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
            if size > 0 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                    let t = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(t.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID, t.dwNumEntries as usize);
                    for r in rows {
                        let lip = Ipv6Addr::from(r.ucLocalAddr).to_string();
                        let rip = Ipv6Addr::from(r.ucRemoteAddr).to_string();
                        let state = match r.dwState {
                            1 => "CLOSED", 2 => "LISTEN", 3 => "SYN_SENT", 4 => "SYN_RECV",
                            5 => "ESTABLISHED", 6 => "FIN_WAIT1", 7 => "FIN_WAIT2", 8 => "CLOSE_WAIT",
                            9 => "CLOSING", 10 => "LAST_ACK", 11 => "TIME_WAIT", _ => "?",
                        };
                        out.push(NetConn {
                            pid: r.dwOwningPid,
                            process: pname(r.dwOwningPid),
                            protocol: "TCP6".into(),
                            local: format!("{lip}:{}", u16::from_be((r.dwLocalPort & 0xffff) as u16)),
                            remote: format!("{rip}:{}", u16::from_be((r.dwRemotePort & 0xffff) as u16)),
                            state: state.into(),
                        });
                    }
                }
            }
            // UDP v4
            let mut size = 0u32;
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0);
            if size > 0 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedUdpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0) == 0 {
                    let t = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(t.table.as_ptr() as *const MIB_UDPROW_OWNER_PID, t.dwNumEntries as usize);
                    for r in rows {
                        let (lip, lport) = v4(r.dwLocalAddr, (r.dwLocalPort & 0xffff) as u16);
                        out.push(NetConn {
                            pid: r.dwOwningPid,
                            process: pname(r.dwOwningPid),
                            protocol: "UDP".into(),
                            local: format!("{lip}:{lport}"),
                            remote: "*:*".into(),
                            state: "-".into(),
                        });
                    }
                }
            }
            // UDP v6
            let mut size = 0u32;
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0);
            if size > 0 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedUdpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0) == 0 {
                    let t = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(t.table.as_ptr() as *const MIB_UDP6ROW_OWNER_PID, t.dwNumEntries as usize);
                    for r in rows {
                        let lip = Ipv6Addr::from(r.ucLocalAddr).to_string();
                        out.push(NetConn {
                            pid: r.dwOwningPid,
                            process: pname(r.dwOwningPid),
                            protocol: "UDP6".into(),
                            local: format!("{lip}:{}", u16::from_be((r.dwLocalPort & 0xffff) as u16)),
                            remote: "*:*".into(),
                            state: "-".into(),
                        });
                    }
                }
            }
        }
        out
    }

    fn prot(p: u32) -> String {
        match p {
            PAGE_NOACCESS => "---",
            PAGE_READONLY => "r--",
            PAGE_READWRITE => "rw-",
            PAGE_WRITECOPY => "rw-",
            PAGE_EXECUTE => "--x",
            PAGE_EXECUTE_READ => "r-x",
            PAGE_EXECUTE_READWRITE => "rwx",
            PAGE_EXECUTE_WRITECOPY => "rwx",
            _ => "???",
        }
        .to_string()
    }

    pub fn memory_map(pid: u32) -> Vec<MemRegion> {
        let mut out = Vec::new();
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut addr = 0usize;
            loop {
                let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let n = VirtualQueryEx(h, addr as *const _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
                if n == 0 {
                    break;
                }
                if mbi.State == MEM_COMMIT {
                    out.push(MemRegion {
                        start: mbi.BaseAddress as u64,
                        end: mbi.BaseAddress as u64 + mbi.RegionSize as u64,
                        perms: prot(mbi.Protect),
                        name: String::new(),
                    });
                }
                addr = mbi.BaseAddress as usize + mbi.RegionSize;
                if addr == 0 {
                    break;
                }
            }
            CloseHandle(h);
        }
        out
    }

    pub fn read_memory(pid: u32, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        unsafe {
            let h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return Err("OpenProcess failed (need permission; try running as administrator)".into());
            }
            let mut buf = vec![0u8; len.min(1 << 20)];
            let mut read = 0usize;
            let ok = ReadProcessMemory(h, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(), &mut read);
            CloseHandle(h);
            if ok == 0 {
                Err("ReadProcessMemory failed (protected region?)".into())
            } else {
                buf.truncate(read);
                Ok(buf)
            }
        }
    }
}

// ------------------------------------------------------------------ other OSes

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod imp {
    use super::*;
    pub fn processes() -> Vec<ProcessInfo> {
        Vec::new()
    }
    pub fn connections() -> Vec<NetConn> {
        Vec::new()
    }
    pub fn memory_map(_pid: u32) -> Vec<MemRegion> {
        Vec::new()
    }
    pub fn read_memory(_pid: u32, _addr: u64, _len: usize) -> Result<Vec<u8>, String> {
        Err("not supported on this OS".into())
    }
}

pub use imp::*;

/// Per-process detail for the live view: threads, resident memory, state.
#[derive(Serialize, Clone, Debug, Default)]
pub struct ProcessDetail {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub ppid: u32,
    pub threads: u32,
    pub rss_kb: u64,
    pub state: String,
}

#[cfg(target_os = "linux")]
pub fn process_detail(pid: u32) -> Option<ProcessDetail> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let get = |k: &str| status.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
    let info = processes().into_iter().find(|p| p.pid == pid);
    let num = |v: Option<String>| -> u64 {
        v.map(|x| x.split_whitespace().next().unwrap_or("").parse::<u64>().unwrap_or(0)).unwrap_or(0)
    };
    Some(ProcessDetail {
        pid,
        name: get("Name:").or_else(|| info.as_ref().map(|p| p.name.clone())).unwrap_or_default(),
        path: info.as_ref().map(|p| p.path.clone()).unwrap_or_default(),
        ppid: info.as_ref().map(|p| p.ppid).unwrap_or(0),
        threads: num(get("Threads:")) as u32,
        rss_kb: num(get("VmRSS:")),
        state: get("State:").unwrap_or_default(),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn process_detail(_pid: u32) -> Option<ProcessDetail> {
    None
}

/// Files mapped into a process: its loaded modules. Linux reads the maps file;
/// other systems return an empty list rather than a guess.
#[cfg(target_os = "linux")]
pub fn modules(pid: u32) -> Vec<String> {
    let mut out: Vec<String> = memory_map(pid)
        .into_iter()
        .map(|m| m.name)
        .filter(|n| !n.is_empty() && n.starts_with('/'))
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(not(target_os = "linux"))]
pub fn modules(_pid: u32) -> Vec<String> {
    Vec::new()
}

/// Whether module enumeration works on this system, so the UI can say so once
/// instead of showing an empty list that looks like "no modules".
pub fn modules_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Render every process as an indented tree, parents above their children.
pub fn process_tree() -> Vec<String> {
    tree_lines(&processes())
}

fn tree_lines(procs: &[ProcessInfo]) -> Vec<String> {
    use std::collections::HashMap;
    let known: Vec<u32> = procs.iter().map(|p| p.pid).collect();
    let mut kids: HashMap<u32, Vec<&ProcessInfo>> = HashMap::new();
    let mut roots: Vec<&ProcessInfo> = Vec::new();
    for p in procs {
        if p.ppid != 0 && known.contains(&p.ppid) && p.ppid != p.pid {
            kids.entry(p.ppid).or_default().push(p);
        } else {
            roots.push(p);
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<u32> = Vec::new();
    fn walk(p: &ProcessInfo, depth: usize, kids: &HashMap<u32, Vec<&ProcessInfo>>, out: &mut Vec<String>, seen: &mut Vec<u32>) {
        if depth > 32 || out.len() >= 2000 || seen.contains(&p.pid) {
            return;
        }
        seen.push(p.pid);
        out.push(format!("{}{} ({})", "  ".repeat(depth), if p.name.is_empty() { "?" } else { &p.name }, p.pid));
        if let Some(v) = kids.get(&p.pid) {
            for k in v {
                walk(k, depth + 1, kids, out, seen);
            }
        }
    }
    for r in roots {
        walk(r, 0, &kids, &mut out, &mut seen);
    }
    out
}

/// Connections belonging to one of these pids, for watching a process that was
/// just started. Pure filter over the live table.
pub fn connections_of(pids: &[u32]) -> Vec<NetConn> {
    connections().into_iter().filter(|c| pids.contains(&c.pid)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn live_process_list_has_names_and_parents() {
        let p = processes();
        assert!(!p.is_empty(), "a linux box always has processes");
        assert!(p.iter().any(|x| !x.name.is_empty()));
        let me = process_detail(std::process::id()).expect("this process must be visible");
        assert!(me.threads >= 1, "{me:?}");
        assert!(!process_tree().is_empty());
        let _ = connections();
        let _ = connections_of(&[0]);
    }

    #[test]
    fn tree_puts_a_child_under_its_parent() {
        let p = vec![
            ProcessInfo { pid: 1, name: "init".into(), path: String::new(), ppid: 0, cmdline: String::new() },
            ProcessInfo { pid: 2, name: "child".into(), path: String::new(), ppid: 1, cmdline: String::new() },
            ProcessInfo { pid: 3, name: "orphan".into(), path: String::new(), ppid: 99, cmdline: String::new() },
        ];
        let lines = tree_lines(&p);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(lines[0], "init (1)");
        assert_eq!(lines[1], "  child (2)", "a child sits one level under its parent: {lines:?}");
        assert_eq!(lines[2], "orphan (3)", "a parent outside the list makes the process a root: {lines:?}");
    }
}
