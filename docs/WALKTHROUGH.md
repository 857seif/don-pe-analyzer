# Recording pack: the 13 planned walkthrough videos

This file is the shooting script for the videos listed in README section 4. It is
written so a recording session needs no decisions: what to open, what to click,
what to say, and how long each beat runs.

Every sample named here is a harmless test file built for teaching, or an open
file from the fixtures folder. Nothing in any video is executed. Say that out
loud in video 1 and again in video 7.

Record from a source checkout: the samples live in `tests/fixtures/`, and the
release zip carries only the `crypt-*` and `reddit-*` teaching files.

## Capture setup

| Item | Value |
|---|---|
| Window | 1360 x 840, maximised on a 1920 wide screen so the recording has margin |
| Theme | dark (the light theme is a setting, show it once in video 7) |
| Font | default; do not scale up, the recording already crops |
| Sample folder | `tests/fixtures/` |
| Terminal | 100 x 30, dark, same font family as the app so cuts do not jump |
| Cursor | visible, slow moves, one click per beat |
| Audio | narration recorded separately against the picture, so a re-take does not re-shoot |

Naming: `don-v01-tour.mp4`, `don-v02-summary-structure.mp4`, and so on. Keep the
unlisted upload list in the same order as the README table.

Pacing rule for every video: 3 to 6 seconds per beat, no beat without a click, a
scroll or a highlighted line. If a panel needs more than 8 seconds of talking,
zoom the crop instead of holding still.

## Video 1 - Complete tour of Don (about 2 min)

Files: `t64-upx.exe`.

1. Title card over the window: "Don reads files. It never runs them."
2. Open the app on the sample. Read the file name and size from the top bar.
3. Summary tab: point at the verdict card, the four number tiles, and the
   packer row. Do not read every panel.
4. Structure, Code, Data, Runtime: one click each, one sentence each, no
   scrolling.
5. Command line: run `don tests/fixtures/t64-upx.exe triage`, then
   `don tests/fixtures/t64-upx.exe packed`. Say that the window and the terminal
   print the same engine's output.
6. Close on the footer line: "static analysis only; the file is never executed".

## Video 2 - Summary and Structure (about 3 min)

Files: `t64-upx.exe`.

1. Summary: verdict and reasons, then the "why" wording: a finding is a
   capability, not proof.
2. PE Header card: image base, entry point, subsystem, characteristics. Say
   which fields are forgeable (compile stamp, checksum).
3. Sections: point at the high-entropy row, the writable-and-executable row, and
   the stub/loader section verdict.
4. Structure tab: the section table, then the resources card, then the compiler
   card with its evidence lines.
5. End on the entropy panel: where the compressed data actually lives.
6. Advanced tab (same Structure group): the Embedded payloads card, which is the
   carve result: what was found inside the file, and that nothing was written to
   disk.

## Video 3 - Packers and unpacking (about 4 min)

Files: `t64-upx.exe`, then a custom-packer sample (`crypt-iatcall.exe`).

1. Packers tab: named detection, the evidence lines, the DIE card, the decode-key
   hints. Say the hints are unverified.
2. Click `unpack (static)` on the UPX sample. Show the result line: sizes before
   and after, sections, entry point, import count.
3. Open the unpacked file in a second window and show it parses cleanly. Say
   "structurally valid, re-parsed, never run".
4. On the custom-packer sample: show the emulator path and the recovered output.
   Say plainly where it stops short when it does.

## Video 4 - The Code tab (about 4 min)

Files: `t64-upx.exe`, `go-hello.exe`.

1. Functions list: sort by size, open one function, show the disassembly and the
   call sites.
2. Pseudo C: show one function, and the notice that it is an approximation.
3. APIs: capability groups, then click a call site to jump into Functions.
4. Crypto: constants and candidate algorithms.
5. Reverse engineering view: xrefs and thunks, on the Go sample.

## Video 5 - The Data tab (about 3 min)

Files: `t64-upx.exe`, `archive-mixed.zip`.

1. Strings: filter, the noise toggle, and the "nothing is decrypted at runtime"
   line.
2. Network IOCs: the URL list, the noise toggle, one copy action.
3. Rules and Capa: the rule verdict with its weights, then run the rule set and
   show the capability list it produces.
4. Search and Diff: one search, then a diff against `go-hello.exe` so the result
   is obviously different.

## Video 6 - The 13 Views (about 3 min)

Files: `lookalike-locker.exe`.

1. Walk the Views strip left to right, one sentence per view, no scrolling.
2. Stop on the ransomware-like view and the ransom note text.
3. Show that each view is the same data with a different question asked of it.

## Video 7 - Runtime, Settings and VirusTotal (about 4 min)

Files: `t64-upx.exe`.

1. Sandbox tab: start the emulator, show the step count and the report. Say that
   the file is interpreted inside Don, not started as a process.
2. Dynamic: the CAPE form. Show that upload needs an explicit confirmation and
   that the server is the user's own.
3. VM hand-off: the package and the checklist. Say Don never touches the VM.
4. Live and Memory: one sentence each.
5. Settings: theme switch to light and back, key storage warning, where the
   config file lives.
6. VirusTotal: hash-only lookup, and the separate upload button.

## Video 8 - Command line, part 1 (about 3 min)

Files: `t64-upx.exe`.

Run in order, one line at a time:
`don FILE info`, `headers`, `sections`, `imports`, `packed`, `strings --min 6`,
`triage`. Say that every subcommand is static and the process exits without
starting the file.

## Video 9 - Command line, part 2 (about 3 min)

Files: `archive-mixed.zip`, `office-macro.docm`, `java-suspicious.jar`.

1. `don FILE archive` on the ZIP.
2. `don FILE triage` on the document and the jar, showing type detection by
   content, not extension.
3. `don FILE case --out DIR`: show the case folder that was written and say the
   sample itself is not copied.
4. Optional integrations: show that nothing leaves the machine unless a key or a
   server was configured.

## Video 10 - Ransomware-like look-alike (about 4 min)

Files: `lookalike-locker.exe`, `lookalike-dl.ps1`, `lookalike-a.js`.

1. Triage the executable: the verdict, the reasons, the rule names.
2. Ransom view: note text and file-extension list.
3. Scripts: `don FILE deobf` on the PowerShell file, then the JavaScript one.
   Show the peeled layers.
4. Close with the capability-versus-proof line again.

## Video 11 - JAR, archives, Android and Office (about 3 min)

Files: `java-suspicious.jar`, `archive-mixed.zip`, `android-sample.apk`,
`office-macro.docm`.

1. Jar: `decompile` to pseudo-source, then the manifest.
2. ZIP: every entry scanned, nothing written to disk.
3. APK: manifest, permissions, embedded DEX.
4. Office: macros, then the equation and RTF cases.

## Video 12 - Other file types (about 3 min)

Files: `py-sample.pyc`, `app.asar`, `t-elf`, `evil-ext.crx`.

1. Python bytecode to pseudo-source.
2. Electron asar listing.
3. ELF: dependencies, RPATH check, symbols.
4. Browser extension: manifest and permissions.

## Video 13 - Compiled languages (about 3 min)

Files: `go-hello.exe`, `t-elf`, plus one Rust sample if one is in the fixtures.

1. Compiler detection and the evidence it used.
2. Go: function table and the Go-specific strings.
3. Rust: the panic and core strings that give it away.
4. ELF: the same three questions answered for a Linux binary.

## Before publishing any video

- No real malware, no personal paths, no keys on screen. Check every frame that
  shows a file path or a settings field.
- Do not show the Live tab while recording: it lists the real connections of the
  machine you are recording on, including local addresses. If a video needs that
  tab, blur the addresses.
- No claim that unpacked or recovered output can be run. The wording is
  "structurally valid, re-parsed".
- No mention of Tauri. The window is a native egui application.
- Captions: burn in English subtitles; the narration is English only.
