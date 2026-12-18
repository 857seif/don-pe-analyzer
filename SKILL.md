---
name: don
description: Static malware triage with Don (Dissect On, github.com/857seif/don-pe-analyzer). Install the right release for this machine, then read a suspicious file without running it - PE headers, sections, imports, entropy, strings, IOCs, packers, unpacking, pseudo-C, YARA/capa matching, emulator traces, reports. Use when asked to analyze a suspicious executable, DLL, script, JAR, APK, ELF, Office document or archive; when a file needs triage, IOC extraction, packer identification, unpacking, or a written report; or when Don is already installed and its commands need to be run correctly.
---

# Don: static file analysis for AI operators

Don reads a file and tells you what it is, how it was built, what it could do, and why it says so. It never runs the file. Everything below was taken from Don 2.0.2 (release tag `V1`) and its source, not from memory.

Don is a **beta**. It is a genuinely capable static analyzer, and it is also a young one: some of its integrations have never been exercised against a live server, its unpackers cover open formats and stop honestly on commercial protectors, and its heuristics will flag the wrong file sometimes. Treat a Don result as evidence to weigh, not a verdict to forward. The limits are listed in `references/limitations.md` and you should read them before you tell anyone a file is clean or malicious.

## When to use this skill

- A file needs a first look: "is this dangerous?", "what is this binary?", "what does it do?"
- Structural questions: sections, entropy, imports, exports, resources, certificates, TLS callbacks, overlay, Rich header, PDB path.
- Code questions without a debugger: disassembly, functions, call graph, cross-references, pseudo-C.
- IOC and detection work: URLs, domains, IPs, mutexes, registry keys, wallet addresses, STIX bundles, YARA rules, capa matches.
- Packer work: identify a packer or protector, unpack open formats, try emulator-assisted recovery of an encrypted stub.
- Scripts and non-PE formats: PowerShell/batch/VBS/JS deobfuscation, JAR/APK, Python bytecode, ELF, Office, ZIP, Electron asar.
- Batch and reporting: sweep a folder, diff two samples, produce an HTML/Markdown/JSON case report.

Do not use Don as an antivirus, as proof that a file is safe, or as a sandbox. Don does not execute samples and does not clean anything.

## Install

Both installers resolve the **latest release through the GitHub API at run time**, pick the asset that matches the machine's OS and architecture, verify the archive, unpack it, put the binaries somewhere sensible, and print the version. Neither hard-codes a release URL.

Linux / macOS shell:

```sh
sh scripts/install.sh
```

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

If neither script can run (no network, locked-down host), `references/install.md` has the manual steps, the source build, and the offline path. Check what you got:

```sh
don --version        # don 2.0.2
```

Two binaries ship together: `don` (command line) and `don-gui` (native desktop window, needs a display). This skill drives `don`. Running `don` with no arguments tries to open the GUI and fails on a headless machine - always pass a file.

## First useful result

```sh
don suspect.exe triage
```

That is one screen: file type from content, hashes, compiler guess, structure score, rule hits, signature state, entry point, import counts, IOC counts, the top reasons behind the verdict, and the exact next commands to run. Read the reasons, not only the score. On a large or unusual file the score can be wrong; `don suspect.exe why` shows every number that produced it.

For machine consumption:

```sh
don suspect.exe triage --json | jq '.verdict_level, .score, .reasons'
```

## Command grammar

```
don <FILE> <COMMAND> [OPTIONS]
```

The file comes **first**, the command second. With no command, `don` runs `info`. Global options (`--json`, `--mode`, `--yes`, `--csv`, `-r`, `--explain`, `--min-score`, `--markdown`) may appear before or after the command.

```sh
don sample.exe headers
don sample.exe strings --min-len 8
don sample.exe report --html report.html --md report.md
don /evidence/inbox triage --csv -r
```

## Where the depth lives

| Reference | Read it for |
|---|---|
| `references/cli.md` | Every command, every flag, every default, with a worked invocation. This is the centre of the skill. |
| `references/analysis-recipes.md` | End-to-end jobs: triage an unknown sample, spot a packer, pull IOCs, decide whether dynamic analysis is worth it, handle a false positive. |
| `references/output-formats.md` | Exact text and JSON shapes, which commands honour `--json` and which do not, report and case layouts, exit codes. |
| `references/install.md` | Installer behaviour, manual install, source build, containers, CI, update, uninstall. |
| `references/troubleshooting.md` | Real failure messages and their causes, including the ones that look like bugs. |
| `references/limitations.md` | What Don cannot do, which parts are unproven, and how to say so in a report. |

## Reading a Don result

Three distinctions decide whether a report is honest:

1. **Capability is not behaviour.** "Process injection API", "debugger check", "ransomware language" mean the file contains the means. Don says this itself, in `behavior`, `apis`, `mitre` and `profile`. Write "contains", not "does".
2. **Static is not dynamic.** Strings built at runtime, unpacked payloads that never touch disk, and anything decrypted with a key the file does not carry are invisible. `emulate`, `unpack --emu` and `decode` widen the view; they do not close it.
3. **A score is not a verdict.** Scores come from named rules and weighted signals. `why` prints the arithmetic. A file that embeds detection rules (Don's own binary is one) can score 100/100 on its own text.

Verdict vocabulary you will see: `CLEAN-LOOKING`, `LOW`, `LOW SUSPICION`, `SUSPICIOUS`, `HIGH`, `MALICIOUS`, `UNKNOWN` (when the content could not be listed). Bands differ per command path; never compare a score from one command with a score from another, and never compare a folder sweep with a single-file triage.

## Rules of engagement

- **Never execute a sample.** Don does not, and neither should you. Do not run `wine`, do not double-click, do not "just check" a Windows binary on a host you care about.
- **Uploads need consent.** `dynamic` uploads to a CAPE server the user hosts and requires `--yes`. `vt --upload` sends the file to VirusTotal and requires `--yes`. `ai-summary` sends report text to an LLM provider. Never pass `--yes` on someone else's behalf; ask.
- **A hash lookup is not an upload.** `vt` without `--upload` sends only the SHA-256.
- **Work on copies, in a scratch directory.** Some commands write next to the input (`.unpacked`, `.recovered1.exe`, `carve --out`, `pseudo --out`, `vm-handoff`).
- **Keep real samples off synced folders.** OneDrive, Dropbox and mail clients will happily ship them onward.

## What Don cannot do (short version)

- No dynamic execution, no sandbox, no kernel or driver emulation. `emulate` is an interpreted user-mode subset that stops on anything it cannot decode.
- No unpacking of commercial protectors (Themida, VMProtect, Enigma, Denuvo). It detects them, explains the evidence, and says it did not unpack them.
- VirusTotal, CAPE and the AI summary need credentials the user supplies; the CAPE and VM paths have not been proven against a live server.
- Pseudo-C, Java pseudo-source and Python pseudo-source are approximations, not decompilation.
- `capa` needs a capa rules folder that the release does not ship.

Full list with severity and workarounds: `references/limitations.md`.
