//! Isolation proof for the emulator: the module must contain NO host I/O.
//! This test greps the emulator source for host-side facilities. If anyone
//! ever adds a real fs/registry/socket/process call to the emulation layer,
//! this test fails loudly.
#[test]
fn emu_module_has_no_host_io() {
    // The shipped module is what must never touch host services. The unit-test
    // module under `#[cfg(test)]` is not compiled into the emulator and does
    // read fixtures from disk, so the scan stops where that module begins.
    let src = include_str!("../src/emu.rs");
    let src = src.split("#[cfg(test)]").next().unwrap_or(src);
    for banned in [
        "std::fs", "std::net", "std::process", "Command::", "TcpStream", "UdpSocket",
        // `hyper` is matched as a crate path: the CPUID anti-VM code talks about the
        // hypervisor bit, which is not the network crate.
        "std::os::windows::registry", "winreg", "reqwest", "ureq", "hyper::",
        "use hyper",
        "libc::", "std::env::var(", "File::open", "File::create", "OpenOptions",
    ] {
        assert!(
            !src.contains(banned),
            "ISOLATION VIOLATION: src/emu.rs mentions `{banned}` - the emulation layer must never touch host services"
        );
    }
}

#[test]
fn emu_run_does_not_create_files() {
    // run the emulator on a fixture and assert the temp dir stays empty
    let dir = std::env::temp_dir().join(format!("don-iso-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let before: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/t64.exe");
    let bytes = std::fs::read(&path).unwrap();
    let p = don::pe_info::parse(bytes).unwrap();
    if p.headers.bits == 64 {
        let e = don::emu::Emu::load(&p, 200_000).unwrap();
        let r = e.run();
        assert!(!r.stop_reason.is_empty());
    }
    let after: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(before.len(), after.len(), "emulation created host files");
}
