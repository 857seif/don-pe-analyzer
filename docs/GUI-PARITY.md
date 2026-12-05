# CLI -> GUI parity matrix

## Rail and pages (window, 2026-12-05)

The window has one left rail in two columns: the section by name, and every page of that section. Nine sections:

| Section | Pages |
|---|---|
| Summary | Overview, Anomalies, Behavior, MITRE ATT&CK |
| Structure | Sections, Imports, Resources, Compiler, Packers, Decode, Advanced |
| Code | Functions, Pseudo-C, Interesting APIs, Crypto, Hex, Reverse engineering it |
| Data | Search all, Strings, Network IOCs, Rules, Capa, Diff |
| Runtime | Sandbox, Dynamic, VM hand-off, Live, Memory |
| Settings | Settings |
| CLI | CLI commands |
| Views | Views |
| VirusTotal | VirusTotal |

The matrix below is the CLI-to-GUI audit; it is older than the rail above and is kept because it names the surface that answers each command.

Method: every command in src/cli_ref.rs (65, the CLI catalog shown on the "CLI commands" tab) plus `ai-summary` (main.rs). Statuses from source inspection of src/gui.rs imports/handlers; a "Covered" entry names the GUI surface. Entries marked (partial) have a real gap listed at the bottom.

## Covered in the GUI
| CLI command | GUI surface |
|---|---|
| info, triage, headers, hashes, classify, why | Overview (header fields, hashes, verdict pill + reasons) |
| sections | Sections |
| imports | Imports |
| exports | Advanced (export directory rendering) |
| resources | Resources |
| compiler, il, dotnet | Compiler (DIE database, Rich header, .NET IL pseudo-C#) |
| packed, packers | Packers (signatures, DIE, entry-point info) |
| behavior | Behavior (incl. unpacking/decoding-in-memory card) |
| anomalies | Anomalies |
| apis | Interesting APIs (+ xref call-site enrichment) |
| crypto | Crypto |
| rules, yara | Rules |
| mitre | MITRE ATT&CK |
| strings | Strings |
| net, ioc | Network IOCs |
| live | Live |
| emulate | Sandbox (interpreted emulator, narrated as emulation) |
| dynamic | Dynamic (CAPE upload to user's own server) |
| vm-handoff | VM hand-off |
| vt | VirusTotal (hash lookup default, uploads disabled) |
| ai-summary | Settings > AI summary card (provider/model/endpoint, key save/forget, summarize button, disclosure line) |
| case, yara-export, report | Overview export buttons (case folder: IOC/STIX/YARA/summary/report.html; single-file YARA/STIX/JSON export) |
| diff | Diff |
| functions, disasm | Functions |
| pseudo | Pseudo-C |
| decompile | Reverse engineering it (built-in engine + RetDec front-end) |
| py, deobf | script path (script scan + deobfuscation when a script is opened) |
| batch | batch triage mode (DON_BATCH_DIR) - works, but env-var driven, no GUI picker (partial) |

## Verified covered by capture + CLI-output comparison (build 112, t64.exe)
- pdb, exceptions, tls, relocs, cert, loadconfig, overlay: Advanced tab cards match CLI output exactly (pdb path/GUID/age, 240 .pdata entries, relocs 4 blocks/164 entries/DIR64, and the no-TLS/no-cert/no-loadconfig/no-overlay states).
- carve: Advanced "Embedded payloads" card (none found - matches CLI).
- config-extract: Advanced "Config indicators (static)" card (matches CLI).
- entropy: Sections tab - per-section entropy values WITH bars, "High-entropy regions" list matching CLI (0x0010c80.. peak 7.80 .rdata), plus section SHA-256 hashes.
- exports: Advanced Exports card.

## Views tab (build 113) - reusable command panel, click-verified
One panel runs the bundled don engine on the open file and shows the exact CLI output. View selector: graph, callgraph, switches, deadcode, timeline, xrefs, xstrings, similar, profile, ransom, known-good, batch, vm-correlate. Each view has its own labeled controls - format selector (text summary / Graphviz DOT) for graph+callgraph, target-address field for xrefs, second-file field + Browse for similar, advanced arguments optional - plus run, save output and copy. Verified by real clicks: graph text output identical to `don t64.exe graph`; graph with Graphviz DOT selected produced a valid `digraph "entry_point"` identical to `--dot`.

## Partial (exists but narrower than CLI)
- unpack: DONE in 113 - Packers tab buttons call the same unpack/unpack_emu functions as the CLI (native UPX first, official upx -d fallback, packrec engines). Click-verified through real UI input: the button wrote t64-upx.exe.unpacked (valid PE, re-parsed) and rendered the full native-decode result line identical to the CLI.
- xrefs: used internally (API call sites); no dedicated xref browser.
- similar: fuzzy module imported by GUI (Diff); similar-file search flow unverified.
- vm-correlate: vmcorr module exists; GUI correlation flow unverified.
- profile, ransom, known-good: findings feed verdict/Behavior; dedicated views unverified.
- xstrings: stack strings are shown; the CLI xstrings (XOR-obfuscated) view not confirmed in GUI.
- elf, graph, callgraph, switches, deadcode, timeline: no GUI surface found in source inspection.

## Missing (no GUI entry point found)
graph, callgraph, switches, deadcode, timeline, dedicated xstrings view.

## Confirmation/privacy controls (standing)
Network sends are explicit and narrated: VT hash lookup button (uploads disabled), CAPE upload only in Dynamic/Both mode to the user's own server, AI summarize button states the report text leaves the machine. Key storage: DPAPI on Windows, clearly-labeled plaintext elsewhere (keyfile.rs), masked on display.


## Views verification (build 113, real UI input under a headless X display)
Click-run and compared with the CLI: graph (text + DOT), callgraph, deadcode (+ Save to a typed path, file byte-identical to CLI; Copy checked via the clipboard, identical), timeline, ransom, xstrings, similar (second file path with a space), xrefs (empty and populated target), known-good (mark / list / remove, isolated config), vm-correlate (artifacts folder), batch (folder + HTML table written). switches and profile rendered through the same engine call; not line-compared separately.
Not verifiable here: the native Browse... file dialogs (typed paths are verified instead), real-display behaviour, Windows execution.
Engine discovery: Views runs the `don` binary next to the running executable (or DON_CLI); a plain `cargo build --release` produces both side by side. Missing engine gives a clear error message.
