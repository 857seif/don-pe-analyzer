//! Guided hand-off into an ISOLATED analysis VM that the analyst controls.
//!
//! Hard safety line: Don never starts, drives, or connects to any VM, and never
//! runs the sample anywhere. This module only packages the sample with a sha256
//! manifest and a plain instruction sheet, after an explicit typed confirmation.
//! The analyst carries the folder into their own isolated VM (network OFF) and
//! runs whatever they choose there, entirely outside Don.

use std::path::{Path, PathBuf};

use crate::hashes::{hex, sha256};

/// Safety checklist shown every time, confirmed or not.
pub const CHECKLIST: &str = "\
VM hand-off safety checklist
 1. The VM is one YOU control, and it is isolated: no shared folders, no clipboard sharing, no drag-and-drop.
 2. The VM network is OFF (cable disconnected / host-only with no route). Malware must never reach a network.
 3. Take a clean snapshot BEFORE the run, and revert to it AFTER the run.
 4. Copy the hand-off folder in, verify the sha256 inside the VM, then run the sample yourself, in the VM only.
 5. Watch it with your own tools (Process Monitor, Regshot, Autoruns, ...). Export any logs you want Don to correlate later.
 6. Don never ran, and will never run, this sample. Everything past the copy happens inside your VM, by you.";

/// What a built hand-off folder contains.
#[derive(Debug)]
pub struct Handoff {
    pub dir: PathBuf,
    pub sample: PathBuf,
    pub manifest: PathBuf,
    pub readme: PathBuf,
    pub sha256: String,
    pub size: u64,
}

/// Build the hand-off folder for `file`. Refuses unless `confirmed` (the user
/// typed --i-have-an-isolated-offline-vm). Confirmation is required every time.
pub fn build(file: &Path, out: Option<&Path>, confirmed: bool) -> Result<Handoff, String> {
    let data = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let sum = hex(&sha256(&data));
    if !confirmed {
        return Err(format!(
            "refused: explicit confirmation is required before each hand-off.\n{CHECKLIST}\n\
             Re-run with --i-have-an-isolated-offline-vm once every box above is true."
        ));
    }
    let base_name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sample".into());
    let parent = out
        .map(|p| p.to_path_buf())
        .or_else(|| file.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = parent.join(format!("{base_name}.vmhandoff"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;

    // Renamed to sample.bin so nothing inside the folder is double-click executable.
    let sample = dir.join("sample.bin");
    std::fs::write(&sample, &data).map_err(|e| format!("cannot write {}: {e}", sample.display()))?;

    let manifest = dir.join("MANIFEST.sha256");
    let manifest_text = format!(
        "# Don VM hand-off manifest\n# Verify this hash INSIDE the isolated VM before running anything.\n{sum}  sample.bin\n# original name: {base_name}\n# size: {} bytes\n",
        data.len()
    );
    std::fs::write(&manifest, manifest_text).map_err(|e| format!("cannot write {}: {e}", manifest.display()))?;

    let readme = dir.join("README.txt");
    let readme_text = format!(
        "Don VM hand-off for: {base_name}\nsha256: {sum}\n\n{CHECKLIST}\n\n\
         After the run, export your observations (ProcMon CSV, Regshot files, dropped files)\n\
         and point Don at them for correlation. Don never touches the VM itself.\n"
    );
    std::fs::write(&readme, readme_text).map_err(|e| format!("cannot write {}: {e}", readme.display()))?;

    Ok(Handoff { dir, sample, manifest, readme, sha256: sum, size: data.len() as u64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_without_confirmation_and_nothing_is_written() {
        let dir = std::env::temp_dir().join("don_vmho_test_refuse");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t.exe");
        std::fs::write(&f, b"MZ fake teaching bytes").unwrap();
        let err = build(&f, None, false).unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(err.contains("network is OFF"), "checklist shown: {err}");
        assert!(!dir.join("t.exe.vmhandoff").exists(), "nothing written without confirmation");
    }

    #[test]
    fn builds_package_with_matching_hash_when_confirmed() {
        let dir = std::env::temp_dir().join("don_vmho_test_ok");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("t.exe");
        let bytes = b"MZ fake teaching bytes for handoff";
        std::fs::write(&f, bytes).unwrap();
        let h = build(&f, None, true).unwrap();
        assert_eq!(h.sha256, hex(&sha256(bytes)));
        assert_eq!(std::fs::read(&h.sample).unwrap(), bytes);
        let man = std::fs::read_to_string(&h.manifest).unwrap();
        assert!(man.contains(&h.sha256) && man.contains("sample.bin"), "{man}");
        let read = std::fs::read_to_string(&h.readme).unwrap();
        assert!(read.contains("snapshot") && read.contains("network is OFF"), "{read}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
