use std::error::Error;
use sysinfo::System;

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub name: String,
    pub pid: i32,
    pub memory_kb: u64,
    pub cpu_usage: f32,
    pub exe_path: String,
}

pub fn get_running_processes_light() -> Result<Vec<ProcessInfo>, Box<dyn Error>> {
    let mut sys = System::new();
    sys.refresh_processes();

    let procs = sys
        .processes()
        .values()
        .map(|p| ProcessInfo {
            name: p.name().to_string(),
            pid: p.pid().as_u32() as i32,
            memory_kb: p.memory() / 1024,
            cpu_usage: p.cpu_usage(),
            exe_path: p
                .exe()
                .map(|e| e.display().to_string())
                .unwrap_or_default(),
        })
        .collect();

    Ok(procs)
}

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "powershell", "rundll32", "vbc.exe", "mshta", "wscript",
    "cscript", "regsvr32", "msiexec", "certutil", "bitsadmin",
    "netsh", "sc.exe", "at.exe", "schtasks",
];

pub fn is_suspicious_process(name: &str) -> bool {
    let n = name.to_lowercase();
    SUSPICIOUS_KEYWORDS.iter().any(|p| n.contains(p))
}

pub fn is_injected_process(_pid: &i32) -> bool {
    false
}

pub fn is_keylogger(name: &str) -> bool {
    let n = name.to_lowercase();
    n.contains("keylog") || n.contains("hook") || n.contains("keyboard")
}

pub fn suspend_process(pid: i32) -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        Command::new("pssuspend")
            .arg(pid.to_string())
            .output()
            .ok();
    }
    Ok(())
}

pub fn resume_process(pid: i32) -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        Command::new("pssuspend")
            .args(&["-r", &pid.to_string()])
            .output()
            .ok();
    }
    Ok(())
}

pub fn terminate_process(pid: i32) -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        Command::new("taskkill")
            .args(&["/F", "/PID", &pid.to_string()])
            .output()
            .ok();
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::process::Command;
        Command::new("kill")
            .args(&["-9", &pid.to_string()])
            .output()
            .ok();
    }
    Ok(())
}