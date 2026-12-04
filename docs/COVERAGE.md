# Tested-coverage matrix (release candidate, build 111)

Scope rule: claims below are limited to the tested corpus (self-made benign fixtures + 18-file benign real-file corpus). No universal claims.

| Area | Status |
|---|---|
| PE static analysis (headers, sections, imports, exports, resources, TLS/relocs/cert parsing) | Tested: unit + integration tests on fixtures and benign corpus (326 tests green, Linux) |
| Detection (packers incl. UPX/scrambled-UPX, MPRESS, ASPack, PECompact v2 ID, compiler/DIE, anomalies, behavior, MITRE, YARA) | Tested on fixtures + benign corpus; detection checks re-run against benign files to catch false positives |
| Unpacking: UPX (official tool), MPRESS, ASPack (LZX), packrec | Tested on self-made packed fixtures. Output is "structurally valid, re-parsed", never labeled runnable |
| Interpreted x86 emulator (Sandbox tab) | Tested on self-made benign programs; interpreted only, narrated as emulation, not execution |
| Other formats: ELF, JAR/APK, Python/scripts, Office, archives, .NET IL | Partial: analyzers exist with fixture tests; not every format exercised end-to-end in GUI |
| AI summary (OpenRouter/OpenAI-compatible/Anthropic/Gemini) | Wire shapes pinned by mock-server tests for all 4 providers. Live: one authorized OpenRouter call (2026-12-01) = auth+transport verified at cost 0, content empty by design (reasoning model, 16-token cap); no content-quality live test yet. Gemini: key validated against live model list; no generation call yet (pending account-tier confirmation) |
| VirusTotal | Mock-tested only. Live hash lookup NEVER run |
| CAPE sandbox upload | Config UI + client implemented; UNTESTED against a real server (user must supply his own CAPE) |
| VM hand-off / vm-correlate | Implemented; untested end-to-end (needs user's isolated VM) |
| GUI (native egui) | Builds green on Linux; windows-gnu cargo check green; per-tab visual verification in progress (see GUI-PARITY.md) |
| Key storage | Windows: DPAPI (CryptProtectData). Other platforms: plaintext file with explicit in-app warning. Mock-tested; DPAPI path compile-checked (windows-gnu), not run on a real Windows machine |
| Report/case export | Fixture-tested (IOC/STIX/YARA/HTML/MD writers) |
