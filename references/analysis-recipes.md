# Analysis recipes

Real jobs, in the order an analyst actually meets them. Every command here was run against Don 2.0.2; the outputs shown are real.

Standing rule for all of them: the sample is never executed. Don does not run it, and neither do you. Work on a copy in a scratch directory, because several commands write next to their input.

---

## 1. Triage an unknown file

**Use when** someone hands you a file and asks "is this dangerous?".

```sh
cp suspect.exe /tmp/work/ && cd /tmp/work
don suspect.exe triage
don suspect.exe why
```

**How to read it.** In this order:

1. `true type` - what the content actually is, regardless of the extension. A `.pdf` that reports `Windows PE executable` is the whole story.
2. `signature` - `signed` / `unsigned`. Unsigned is normal for malware and for small tools; it is a fact, not a verdict.
3. `compiler` - a Rust/Go/.NET binary that claims to be a document is a mismatch worth chasing.
4. `structure` and `rules` - the two scores. They disagree often; that is information.
5. `top reasons` - the only part that matters for the decision. Read every line.
6. `next steps` - Don's own suggestion of which commands to run next.

**Decision points.**

- `MALICIOUS` or `HIGH` with reasons you can restate in one sentence each: treat as malicious, continue to recipe 5 (IOCs) and recipe 6 (ransomware) as applicable.
- `CLEAN-LOOKING` but the file is unsigned, packed, or has a strange compiler: the score is not evidence of safety. Run `packed`, `strings` and `net` before saying anything reassuring.
- A score that contradicts what you can see (a known-good tool scoring 100/100): go to recipe 9.
- A file that is 50 MB or more: `info` and `report` take tens of seconds. `triage` first, then the specific commands you need.

**Pitfall (machine readers).** On a PE, `triage --json` reports `verdict_level` and `score` from the *rules* line, so it can say `CLEAN 0` while the human text says `LOW SUSPICION 12/100`. The real verdict is the `malicious / benign:` entry in `reasons[]`; `report --json-file` gives the same numbers as a proper object.

**Pitfall.** `triage` on a single file and `triage` on a folder do not use the same scoring path. The folder sweep is lighter and will call the same file `CLEAN 0` where the single-file run says `LOW SUSPICION 12/100`. Re-run the file individually before you write a verdict.

---

## 2. Build a case someone else can check

**Use when** the answer will be forwarded, filed, or argued with.

```sh
sha256sum suspect.exe
don suspect.exe hashes
don suspect.exe why
don suspect.exe report --html case/report.html --md case/report.md --json-file case/report.json
don suspect.exe case --out case/full
```

`case` writes `ioc.json`, `stix.json`, `rule.yar`, `report.html` and `SUMMARY.txt` and does not copy the sample. Keep the sample hash beside it; that hash is what makes the case reproducible.

**How to read it.** `SUMMARY.txt` is the human front page. `report.json` is the machine record - see `output-formats.md` for its keys.

**Pitfall.** The HTML report is self-contained and safe to mail. The STIX bundle and the YARA rule are *static evidence*, not detections; a rule generated from strings will also match benign files that share those strings. Test before deploying.

---

## 3. Decide whether dynamic analysis is worth it

**Use when** you must decide between "static is enough" and "this needs a sandbox or a VM".

```sh
don suspect.exe packed
don suspect.exe packers
don suspect.exe entropy
don suspect.exe profile
```

**Decision table.**

| What you see | What it means | Next step |
|---|---|---|
| `packed.level: normal`, `opaque: false`, imports and strings readable | Static is enough for a first report | Recipes 1, 5 |
| A known packer (UPX, MPRESS) | The payload is inside; unpack it | Recipe 4 |
| `opaque: true`, entry point in a high-entropy section, few imports | The payload is encrypted and static analysis cannot see it | `unpack --emu`, then recipe 4; if that fails, dynamic is justified |
| `not_measured` entries in `packed --json` | Some checks could not run | Do not read that as clean; say which checks did not run |
| Protector named (Themida, VMProtect, Enigma) | Not unpacked by Don, by design | Dynamic analysis, or a dedicated unpacker; say so plainly |

**Pitfall.** "Nothing found" and "nothing visible" are different sentences. When the file is opaque, the honest line is "encrypted, statically opaque, needs a sandbox", not "no indicators".

---

## 4. Identify a packer and get the payload out

**Use when** the file is packed, or looks wrong without a named packer.

```sh
don suspect.exe packers
don suspect.exe packed
don suspect.exe unpack                        # writes suspect.exe.unpacked
don suspect.exe unpack --emu                  # generic: follow the stub
don suspect.exe decode --out recovered.bin    # encrypted blob, no stub to follow
```

**How to read it.**

- `packers` names the family and shows the evidence (section names such as `UPX0`/`UPX1`, the `UPX!` marker, entry-point signatures) plus a stub section analysis and decode-key candidates.
- `unpack` prints whether the output is *structurally valid and re-parsed* - that phrase means the headers parse, not that the program is safe.
- `unpack --emu` names the hand-off shape it saw: a jump into memory the stub allocated, a section hop, or a call into recovered code that returned. The verdict `RECOVERED` requires a clean finish, an entry point outside protector and data sections, and enough changed bytes in the entry section. Read the verdict, then read the rules it passed and failed.
- `decode` reports the method, the key and every layer, for payloads with no stub to follow.

**Decision points.**

- Unpacked cleanly: run the full recipe on the recovered file (`triage`, `net`, `config-extract`). Treat it as a new sample with its own hashes.
- `unpack --emu` says `not recovered`: that is a real result. Report it as "the stub did not yield an image under N steps" and move to dynamic.
- Commercial protector: stop. Do not spend an hour on an emulator run that the design will not complete; say what it is and what it would need.

**Pitfalls.** `--steps` is an initial budget that the emulator may raise 5x, up to 100,000,000 - the report states what it actually ran, so quote that number. A failed recovery is never a clean result.

---

## 5. Pull indicators for a blocklist or a TIP

**Use when** you need things someone can act on: domains, IPs, URLs, mutexes, registry keys, wallets.

```sh
don suspect.exe net
don suspect.exe classify
don suspect.exe config-extract
don suspect.exe strings --min-len 8
don suspect.exe xstrings                 # if strings look obfuscated
don suspect.exe ioc --json > iocs.json
don suspect.exe ioc --stix > iocs.stix.json
```

**Quality filter before you publish anything.**

- Drop infrastructure that belongs to Microsoft, the compiler, or a package registry. `net --json` puts each endpoint's family in `endpoints.families`; `classify` separates user agents from URLs.
- A URL inside a Rust or Go binary is often a crate or module path, not a C2. Don's `triage` line already says when host-like strings match Go/Rust package names and are not counted - read that note.
- Keep the offset (`0x...`) and the section for each indicator. "URL at 0x400 in .rdata" is checkable; a bare string is not.
- Mutexes and Run-key paths are behaviour indicators, not blocklist material.

**Pitfall.** Nothing in a static IOC list tells you the sample ever contacted any of it. Write "strings present in the file", not "contacts".

---

## 6. First look at a suspected ransomware sample

```sh
don suspect.exe triage
don suspect.exe ransom
don suspect.exe crypto
don suspect.exe classify
don suspect.exe config-extract
don suspect.exe behavior
```

**How to read it.** `ransom` reports extension, note, crypto scheme, recovery sabotage (shadow-copy deletion, backup service tampering), targets and payment details, each with evidence, and says `HEURISTIC - static evidence, not a verdict`. `crypto` separates embedded algorithm tables from crypto API imports. `classify` surfaces wallet addresses, ransom-note filenames and target extensions.

**Decision points.** A named variant needs agreement between at least two of: the note text, the extension, the crypto scheme, the family markers in `profile`. One matching string is not a family attribution - write "consistent with" instead.

**Pitfall.** Ransomware families share strings with each other and with legitimate backup tools. `recovery sabotage` strings appear in IT administration software too.

---

## 7. Check what a file claims to be

**Use when** a file's provenance matters: is it really signed, who built it, when.

```sh
don suspect.exe cert
don suspect.exe timeline
don suspect.exe compiler
don suspect.exe resources
don suspect.exe pdb
```

**How to read it.**

- `cert`: the digest check tells you whether the signature matches the bytes. The certificate chain, RSA signature and timestamp are **not** verified - the output says so. Read `self-signed:`, the `valid:` range and any `FLAG:` lines.
- `timeline`: compile stamp, Rich header tool ids, certificate dates and manifest in one place. A compile stamp that is later than the certificate, or Rich ids from a toolchain that did not exist at that date, is a forgery signal.
- `pdb`: a build path is one of the most useful attribution artifacts in a sample - it names a developer's directory structure.
- `resources`: version info, company name, original filename, manifest's requested execution level.

**Pitfall.** Timestamps are trivially forged and Don says so. Never date a sample from the PE header alone.

---

## 8. Understand what a binary does without running it

**Use when** you need behaviour, not just a verdict.

```sh
don suspect.exe apis
don suspect.exe behavior
don suspect.exe mitre
don suspect.exe functions --with-apis
don suspect.exe pseudo --func 0x140001250
don suspect.exe xrefs --to 0x140003000
don suspect.exe callgraph
don suspect.exe switches
```

**Workflow that scales to large binaries.** `functions --with-apis` narrows thousands of functions to the ones touching interesting APIs. Pick one, `disasm --func` it, then `pseudo --func` for the shape. `xrefs --to <address>` finds who calls it. `callgraph --dot` gives the whole picture when you need to present it.

**Pitfall.** Pseudo-C is an approximation: types are guesses and structure recovery is heuristic. Never quote pseudo-C as if it were source. Quote the disassembly, and cite the address.

---

## 9. Handle a false positive

**Use when** Don flags something you believe is benign - your own build, a signed tool, a vendor utility.

Don's own 58 MB binary is the worked example: `triage` on it reports `rules: high (100/100)`, `MALICIOUS (100/100)`, and 26 of 107 bundled rules matched, because the binary *contains* the text of those rules. The score is arithmetic on strings, not a judgement.

```sh
don tool.exe why                          # every number, and what produced it
don tool.exe rules --list                 # what the bundled set contains
don tool.exe rules                         # which rules matched
don tool.exe known-good --add --note "our build agent output"
don tool.exe why                          # confirm the file is now marked
```

**What to do with the finding.** `known-good --add` records the exact SHA-256 so the file is down-weighted on this machine, and `known-good --ignore-rule <name>` suppresses one rule everywhere. Findings stay visible in the output - nothing is hidden, which is what makes the list safe to keep.

**Pitfall.** Never mark a file known-good on someone else's machine, and never use the list to make a report look cleaner. It is a local analyst convenience, not a verdict.

---

## 10. Obfuscated scripts

```sh
don sample.ps1 triage
don sample.ps1 deobf
don sample.js deobf
don sample.vbs deobf
```

`deobf` peels layers and prints the readable text of each. `triage` reports how many encoded layers it decoded. Take the innermost layer into `net` and `classify` if you need indicators from it - save it to a file first, and run Don on that file.

**Pitfall.** The decoded text is attacker-authored content. Do not run it, and do not paste it into a shell.

---

## 11. Non-PE files

| File | Command | Notes |
|---|---|---|
| ZIP / container | `don evidence.zip archive` | Every entry triaged in memory. `overall` is the worst verdict inside. |
| JAR / APK / .class | `don app.jar decompile` | Pseudo-source; `--raw` for the instruction listing. APKs also go through `triage`. |
| Python / PyInstaller | `don tool.exe py` | Archive listing plus `.pyc` to pseudo-source; `--raw` for opcodes. |
| ELF | `don bin.elf elf` | Dependencies, RPATH, hardening, symbols, entropy. |
| Office document | `don doc.docx triage` | Macros and embedded objects surface through `triage`, `carve` and `strings`. |
| Electron app | `don app.asar asar --extract /tmp/asar` | List first; extract only when you want the files. |
| Anything | `don file triage` | Type is decided from content, so start here when the extension lies. |

**Pitfall.** A clean `triage` on a document does not mean the document is safe to open - it means Don's static rules found nothing. Open untrusted documents in a disposable VM.

---

## 12. Sweep a folder or keep a zoo under watch

```sh
don /evidence/inbox triage --csv -r > sweep.csv
don /evidence/inbox triage --markdown --min-score 40
don /evidence/samples batch --html-file batch.html > today.jsonl
don /evidence/samples batch --baseline yesterday.jsonl > diff.jsonl
```

`batch` gives one JSON object per file, marks files `new` / `changed` / `unchanged` against a baseline by SHA-256, and lists removed ones. That is the cheapest way to notice a new build of something you already track.

**Pitfall.** The sweep's score is not the single-file score (see recipe 1). Use the sweep to *find* candidates, then triage each candidate individually.

---

## 13. Compare two samples (variant analysis)

```sh
don new.exe diff old.exe
don new.exe similar old.exe
don new.exe hashes
don old.exe hashes
```

`diff` reports changes in imports, exports, sections, IOCs, toolchain and verdict; identical content short-circuits to `identical files (same SHA-256)`. `similar` gives an ssdeep-style score. The per-section SHA-256 lines from `hashes` show *which* parts changed - a variant that only changed `.rdata` is usually a config change, not new code.

**Pitfall.** A high similarity score means shared bytes, not shared family. Two Rust binaries share enormous amounts of library code.

---

## 14. Follow a stub in the emulator

**Use when** a custom packer has no name and no static codec.

```sh
don suspect.exe emulate --steps 2000000
don suspect.exe emulate --trace
DON_EMU_TRACE=1 don suspect.exe unpack --emu
DON_EMU_TRACE_FROM=0x140022760 don suspect.exe unpack --emu
don suspect.exe emulate --watch-addr 0x5000000 --watch-stop 4
don suspect.exe emulate --asm 0x140001000:32 --dump 0x5000000:64
```

**How to read it.** The stop reason tells you what happened: `returned from entry point (clean exit)`, an unsupported instruction, or a step limit. `--watch-addr` with `--prov-depth` gives a provenance chain: which instruction produced the value that landed at an address. `--asm` and `--dump` show the live image at the stop.

**Pitfalls.** Coverage is a subset - an unsupported instruction stops the run, and that is a limit of the model, not a property of the sample. The emulator's stack frame is not Windows's (it starts zeroed), so a stub that reads the loader's argument block sees zeros. Say "the emulator stopped at X" rather than "the sample does Y".

---

## 15. Hand a sample to an isolated VM and fold the results back

**Use when** static work is done and the user wants real behaviour - and has a VM they control.

```sh
don suspect.exe vm-handoff --i-have-an-isolated-offline-vm --out /evidence/handoff
# the user copies /evidence/handoff/*.vmhandoff into the VM, verifies the sha256, runs it, exports logs
don suspect.exe vm-correlate --artifacts /evidence/vmrun
don suspect.exe report --vm-artifacts /evidence/vmrun --html report.html
```

`vm-handoff` refuses without the confirmation flag and prints the six-point isolation checklist instead. `vm-correlate` splits the picture three ways: confirmed by the run, seen only in the run, and static strings the run never touched - that last list is where the interesting gaps are.

**Pitfall.** The confirmation flag is a statement that the VM is isolated with networking off. Never pass it on the user's behalf.

---

## 16. Deliver the result

| Deliverable | Command |
|---|---|
| One screen for a chat message | `don f.exe triage` |
| HTML report to attach | `don f.exe report --html report.html` |
| Markdown for a ticket | `don f.exe report --md report.md` |
| Machine-readable record | `don f.exe report --json-file report.json` |
| Full case folder | `don f.exe case --out /cases/x` |
| One-file case | `don f.exe case --out /cases/x --single /cases/x.html` |
| Indicators for a TIP | `don f.exe ioc --stix` |
| A draft detection | `don f.exe yara-export` then review and test it |

Every one of them must carry the same caveat: static analysis, no execution, capability is not behaviour, and a clean result is not proof of safety.

---

## 17. When Don is the wrong tool

Stop and say so when:

- The question is "what did this do on this machine?" - that needs a sandbox, EDR telemetry or memory forensics, not a static parser.
- The file is protected by Themida, VMProtect, Enigma or a kernel-level protector and the answer must be the payload - Don will name the protector and stop there.
- The file is a macOS Mach-O binary: Don reports the header it can read but is not a Mach-O analyzer.
- The question is "is this file safe to run?" - no static tool can answer that.
- The user needs attribution. Don produces indicators and build artifacts, not attributions.
