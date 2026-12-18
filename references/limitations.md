# Limits

What Don cannot do, which parts are unproven, and how to say so without underselling the tool. Everything here comes from the released binary (2.0.2), the repository (`docs/COVERAGE.md`, `docs/PACKER-MATRIX.md`, `docs/EMULATOR-MODEL-GAPS.md`) or was reproduced while writing this skill.

Don is a **beta**. It is a strong static analyzer with a small number of integrations that have never met a live server. Say that plainly, then say what it does well. Both are true.

## 1. Static means static

Don parses bytes. It does not execute the sample, load it as a library, or open documents in their applications. Consequences to state in any report:

- Strings, API names and embedded blobs are what the file *contains*. Behaviour is inference.
- Payloads that only exist at runtime - decrypted with a key the file does not carry, fetched from the network, assembled in memory - are invisible.
- A `CLEAN-LOOKING` result means "no known bad pattern matched". It is not a safety verdict, and Don never claims one.

What widens the view: `unpack` (open formats), `unpack --emu` (custom stubs), `decode` (encrypted blobs), `emulate` (a user-mode subset), `vm-handoff` + `vm-correlate` (the user's own isolated VM). None of them closes the gap.

## 2. Unpacking: three different levels, and the difference is the point

| Level | What it produces | Families |
|---|---|---|
| Full decode | The code stream decoded into a structurally valid image | UPX (NRV2B/2D/2E, LZMA, calltrick unfilter, scrambled header); MPRESS 2.12-2.19 LZMAT; VMProtect compression mode |
| Structural repair | Correct entry point and import table, code sections still packed | FSG, Petite, PECompact, NSPack, WinUpack, MEW, kkrunchy - and only when the stub uses a transfer shape Don recognises (`push imm32; ret`, a relative jump into an executable non-stub section, or the ASPack `mov eax,imm32; push eax; add eax,[ebp+..]` shape) |
| Detection only | A name, a confidence and the evidence | Themida, VMProtect (virtualized), Enigma, Armadillo, Denuvo and other commercial protectors |

Honest specifics:

- **MPRESS** is proven end to end on one real 2.12-2.19 LZMAT file. The LZMA stub variants (0xB57, 0xB5A) and versions 1.01-1.05 have no real sample and remain unproven.
- **ASPack** decodes its objects correctly but the E8/E9 fixup is not applied, so the static path does not yet produce a usable image. On real ASPack files it stops, says which stage failed, and emulator-assisted recovery is the working route.
- **PECompact** does not decode at all; detection rests on the loader signature.
- **Commercial protectors are never unpacked.** Don names them, explains the evidence, and stops. That is a design decision, not a bug, and it should be reported as "detected, not unpacked".

`unpack --emu` adds a general path for custom stubs: the stub runs in the interpreter, Don takes the first executed byte inside memory the stub wrote as the original-entry-point candidate, dumps the image, rebuilds a PE with a real import directory, and re-reads it. The verdict `RECOVERED` requires a clean finish, an entry point outside protector and data sections, and a minimum share of changed bytes in the entry section. Those thresholds were tuned against the samples at hand, so a sample outside that range can land on the wrong side of the line. It has been tested on self-built crypter stubs, not on real in-the-wild crypters.

## 3. The emulator

`emulate` and `unpack --emu` run on Don's own interpreter: x86-64 decoded and interpreted, with a fake Windows API layer. It is not a sandbox and it is not a VM.

- Coverage is a **documented subset**. An instruction it cannot decode stops the run, and the report says where.
- The initial thread frame is **zeroed**: no command line, no environment block, no loader return address. A stub that reads it gets zeros where Windows gives live addresses, and a pointer computed from it faults at a nonsense address.
- Direct syscalls, kernel-level tricks, and anything that only decrypts inside a real system process are out of reach.
- `--steps` is an initial budget that may be raised up to 5x (never above 100,000,000) while the stub is still writing memory. Quote the budget the run actually used, which the report states.

So: "the emulator stopped at instruction X" is a statement about the model. "The sample does Y" needs evidence the run produced, not an inference from where it stopped.

## 4. Integrations: what is proven

| Feature | State |
|---|---|
| VirusTotal hash lookup | Implemented and mock-tested; **no live lookup had been run** at the time of the coverage matrix. Treat results as unverified until the user's own key produces them. |
| VirusTotal upload | Implemented behind `--upload --yes`. Sends the file. Needs explicit user agreement. |
| CAPE dynamic | Client implemented; **untested against a real CAPEv2**. The user must supply the server. |
| VM hand-off / `vm-correlate` | Implemented; **untested end to end** - it needs a real isolated VM. |
| AI summary | Wire shapes mock-tested for four providers; one live OpenRouter call verified auth and transport. Content quality is not proven. |
| Key storage | Windows: DPAPI. Other platforms: plain text file with an in-app warning. |

None of these affect the static analysis, which is local and needs no network. They do mean: do not present a dynamic or VirusTotal result as verified when it came from a path nobody has exercised.

## 5. Detection quality

- **False positives are real.** Don's own 58 MB binary scores `MALICIOUS 100/100` because it embeds the text of the rules it ships; 26 of 107 bundled rules match it. Any large binary carrying detection text, security tooling or offensive-security strings will do the same.
- Mitigations that exist: `why` (the arithmetic), `apis` marking `common capability` separately, `rules` (which rule matched), `known-good` (record a hash or ignore a rule locally). Use them before escalating.
- The bundled rule set is the heuristic rules plus community material (signature-base DRL-1.1, Elastic 2.0). It is a starter set, not a maintained detection product.
- `rules` has two engines: a built-in subset matcher (fast, small, not full YARA) and yara-x (`--yara`, the real language). The subset engine rejects files it cannot parse, including `#` comments; yara-x aborts the whole compile on one bad rule.
- `capa` needs a rules folder the release does not ship, and skips rules that need features a static build cannot compute. Always quote the loaded/skipped counts.
- `diedb` runs 1132 Detect It Easy scripts; 34 failed here on missing host functions. A script that did not run is not a negative result.
- Detection is not attribution. Family names are hypotheses; a variant name needs agreement between note text, extension, crypto scheme and family markers.

## 6. Scores are not comparable across commands

- Single-file `triage` and folder `triage` use different scoring paths: the same file reads `CLEAN 0` in a sweep and `LOW SUSPICION 12/100` individually.
- `triage`'s structure score, `packed`'s packing score, `apis`/`mitre`'s capability score and `rules`' rule weight are four separate numbers measuring four separate things.
- Verdict bands differ per path (`HIGH` at 60 in one, 50 in another).

Never compare a score from one command with a score from another, and never average them.

## 7. Formats: depth varies

| Format | Depth |
|---|---|
| Windows PE (.exe/.dll/.sys) | Deepest: headers, tables, code, resources, certificates, unpacking, emulation |
| .NET | Metadata, string literals, CIL listing, approximate pseudo-C#. No full decompiler |
| Scripts (PowerShell, JS, VBS, batch) | Layer-by-layer deobfuscation; no full interpreter |
| Java (class/jar), APK | Pseudo-source from bytecode; APK scanning is partial |
| Python (PyInstaller, .pyc) | Archive listing and pseudo-source from bytecode |
| ELF | Dependencies, RPATH, hardening, symbols, entropy. No unpacking, no emulation of ELF |
| Office documents | Static triage, macros and embedded objects via strings/carve; not a document parser |
| ZIP-family archives | Every entry triaged in memory; encrypted and oversized entries are counted as not scanned |
| Electron asar | Listing and extraction |
| Mach-O (macOS) | **Not supported** as an analysis target |

## 8. Platform

- Windows builds: Windows 10 and newer. Windows 7/8.x are not supported by released artifacts (a nightly `-Z build-std` recipe exists in the repository and is untested there).
- Linux builds: x86-64 only, glibc 2.35+, dynamically linked against `liblzma`, `libgcc_s`, `libm`. No musl/Alpine, no arm64.
- No macOS build. Build from source with a Rust 1.95+ toolchain.
- The GUI needs a display; the CLI does not. GUI/CLI parity was still being verified per tab at the coverage snapshot.

## 9. What to write in a report

Use these sentences as they are:

- "Static analysis only; the file was not executed."
- "Don reports capabilities present in the imports, which is not proof that they are used."
- "The file is encrypted and statically opaque; the payload needs dynamic analysis."
- "Don detected Themida and did not unpack it."
- "The result is `CLEAN-LOOKING`, which means no known bad pattern matched - not that the file is safe."
- "This score comes from rule text the file contains, and is a false positive."

Do not write "safe", "clean", "no malware", "not malicious", or a family attribution from a single string.

## 10. Licence

Don is **GPL-2.0-or-later**. Running it, copying it and passing the unmodified binaries on is allowed as long as `LICENSE` and the copyright notice travel with them; distributing a modified version means publishing the modified source under the same licence. Third-party components and their notices are listed in `NOTICE` (UPX/UCL GPL-2.0-or-later, pedump MIT, RetDec MIT, lzma-rs MIT, orcastor/unpack MIT, and others) and contributor credits in `CREDITS.md`. Any packaged distribution - including a paid bundle - has to carry those files.
