use serde::Serialize;
use regex::Regex;

#[derive(Debug, Clone, Serialize)]
pub struct NetworkConnection {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub pid: u32,
}

pub fn get_active_connections() -> Result<Vec<NetworkConnection>, Box<dyn std::error::Error>> {
    let mut connections = Vec::new();

    #[cfg(target_os = "windows")]
    let args = &["-ano"];
    #[cfg(not(target_os = "windows"))]
    let args = &["-anp"];

    let output = {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            std::process::Command::new("netstat")
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()?
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::process::Command::new("netstat")
                .args(args)
                .output()?
        }
    };

    let text = String::from_utf8_lossy(&output.stdout);
    let re = Regex::new(
        r"(?m)^\s*(TCP|UDP)\s+([\d\.]+|\[[\da-fA-F:]+\]):(\d+)\s+([\d\.]+|\[[\da-fA-F:]+\]):(\d+)\s*\S*\s*(\d+)",
    )?;

    for cap in re.captures_iter(&text) {
        let remote = cap[4].to_string();
        if remote == "0.0.0.0" || remote == "::" || remote == "127.0.0.1" || remote == "*" {
            continue;
        }
        connections.push(NetworkConnection {
            local_ip: cap[2].to_string(),
            local_port: cap[3].parse().unwrap_or(0),
            remote_ip: remote,
            remote_port: cap[5].parse().unwrap_or(0),
            protocol: cap[1].to_string(),
            pid: cap[6].parse().unwrap_or(0),
        });
    }

    Ok(connections)
}

static MALICIOUS_PREFIXES: &[&str] = &[
    "185.130.5",
    "94.102.61",
    "45.155.205",
    "185.244.216",
    "5.188.86",
    "91.92.240",
    "194.156.98",
    "185.165.29",
];

static C2_PREFIXES: &[&str] = &[
    "23.227.196",
    "185.130.5",
    "94.102.61",
    "45.155.205",
];

pub fn is_malicious_ip(ip: &str) -> bool {
    MALICIOUS_PREFIXES.iter().any(|bad| ip.starts_with(bad))
}

pub fn is_c2_server(ip: &str) -> bool {
    C2_PREFIXES.iter().any(|c2| ip.starts_with(c2))
}

pub fn block_connection(conn: &NetworkConnection) -> Result<(), Box<dyn std::error::Error>> {
    block_ip(&conn.remote_ip)
}

pub fn block_ip(ip: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let rule_name = format!("BlockIP_{}", ip.replace('.', "_"));
        std::process::Command::new("netsh")
            .args([
                "advfirewall", "firewall", "add", "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ip),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
    }
    Ok(())
}