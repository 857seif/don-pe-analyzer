# Don CLI reference

Taken from `don help <command>` on the released binary (Don 2.0.2, release tag `V1`, published 2026-12-07) and cross-checked against the clap definitions in `src/main.rs`. Where the README and the binary disagree, this file follows the binary and says so.

Grammar, always:

```
don <FILE> <COMMAND> [OPTIONS]
```

- The file is a positional argument that comes **before** the command.
- With no command, `don` runs `info`.
- With no arguments at all, `don` tries to open the GUI. On a headless machine that fails with `gui failed: winit EventLoopError ... neither WAYLAND_DISPLAY nor WAYLAND_SOCKET nor DISPLAY is set`. Always pass a file.
- A folder may be passed instead of a file for `triage`, `batch` and `info`.
- `don help <command>` prints that command's help; `don <FILE> <command> --help` prints the same thing.

## Global options

These are accepted by every command, before or after the command name.

| Option | Effect |
|---|---|
| `--json` | Machine-readable output. Honoured by most commands, silently ignored by a few (see the JSON column below). |
| `--mode <static\|dynamic\|both>` | Analysis mode. Only `report` and `dynamic` act on it. `dynamic`/`both` upload the file to the user's own CAPE server and additionally require `--yes`. Default: `static`. |
| `--yes` | Confirms that the sample may be uploaded to the configured CAPE server (or to VirusTotal with `vt --upload`). |
| `--csv` | With a folder and `triage`: print the sweep as CSV (`file,type,verdict,score,sha256`). |
| `-r`, `--recursive` | With a folder and `triage`: walk sub-folders (depth 8, at most 5000 files). |
| `--explain` | With `triage`: add a plain-language "meaning" line under each known reason. |
| `--min-score <N>` | With a folder and `triage`: only show files scoring at least N. |
| `--markdown` | With `triage`: print a Markdown report (single file or folder). |
| `-h`, `--help` | Help. |
| `-V`, `--version` | Version. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The command ran. **This does not mean the file is clean** - a MALICIOUS verdict still exits 0. |
| 1 | Runtime error (unreadable file, missing config, refused hand-off, network failure). Message goes to stderr as `Error: ...`. |
| 2 | Bad usage: missing required argument, unknown command, unknown flag. clap's message goes to stderr. |

There is no `--fail-on` flag. Scripts that need to branch on the verdict must parse the output (`triage --json`, `batch`, or folder `triage --csv`).

## Command index

`JSON` says whether `--json` produces parseable JSON (verified by running each command on a PE sample).

| Command | One line | JSON |
|---|---|---|
| `info` | Everything except disassembly and pseudo-C; the default command | yes |
| `triage` | One-screen verdict, reasons and next steps; works on any file type | yes |
| `why` | Every number behind the verdicts | text |
| `hashes` | MD5, SHA-256, authentihash, imphash, per-section hashes | yes |
| `headers` | File header, optional header, flags | yes |
| `sections` | Sections with entropy and flags | yes |
| `imports` | Imports grouped by DLL, including delay-load | yes |
| `exports` | Export table | yes |
| `pdb` | PDB path, GUID and age from the debug directory | yes |
| `resources` | Resource tree, version info, manifest | yes |
| `tls` | TLS callbacks (run before the entry point) | yes |
| `relocs` | Base relocation summary | yes |
| `cert` | Authenticode certificates and signed-digest check | yes |
| `loadconfig` | Load Config directory: security cookie, SEH, CFG | yes |
| `exceptions` | Exception directory (`.pdata`) | yes |
| `overlay` | Data appended after the last section | yes |
| `entropy` | Where high-entropy regions actually live | yes |
| `timeline` | Build timeline: compile stamp, Rich tools, certs, manifest, overlay | yes |
| `compiler` | Which language/toolchain built it, with evidence | yes |
| `anomalies` | Structural oddities | yes |
| `strings` | ASCII and UTF-16LE strings | yes |
| `xstrings` | Single-byte-XOR encrypted strings (255 keys) | yes |
| `classify` | Registry keys, paths, mutexes, user agents, emails, wallets, blobs | yes |
| `net` | Network imports plus URLs, IPs, domains, emails in strings | yes |
| `ioc` | IOC export as JSON or a STIX 2.1 bundle | yes |
| `config-extract` | CAPE-style static config extraction | yes |
| `apis` | Interesting API imports grouped by capability | yes |
| `behavior` | Behaviour patterns: injection, persistence, anti-debug/VM, keylogging | yes |
| `mitre` | ATT&CK techniques suggested by the imports | yes |
| `profile` | Heuristic "what does it do" and family guess | yes |
| `packed` | Packed/encrypted heuristics with reasons | yes |
| `packers` | Packer/protector detection and stub analysis | yes |
| `unpack` | Static unpacking; `--emu` for emulator-assisted recovery | text |
| `decode` | Auto-decode an unknown payload (compression, XOR, RC4, AES, ...) | yes |
| `crypto` | Crypto constants and crypto API imports | yes |
| `ransom` | Ransomware variant report | yes |
| `disasm` | Disassemble the entry point or a chosen function | yes |
| `functions` | Functions found by recursive descent | text |
| `graph` | Basic blocks and control-flow graph | yes |
| `callgraph` | Whole-file direct-call graph | yes |
| `xrefs` | Cross-references (code and data) | yes |
| `switches` | Jump-table / switch-table recovery | yes |
| `deadcode` | Executable bytes no discovered function covers | yes |
| `pseudo` | Pseudo-C with structure recovery | text |
| `il` | .NET CIL listing or pseudo-C# | text |
| `dotnet` | .NET metadata overview | text |
| `decompile` | Java bytecode to pseudo-source | text |
| `py` | PyInstaller archive and Python bytecode to pseudo-source | text |
| `deobf` | Peel script obfuscation layer by layer | text |
| `elf` | ELF dependencies, hardening, symbols, entropy | text |
| `archive` | Scan every file inside a ZIP-family container | yes |
| `asar` | List or extract an Electron asar archive | text |
| `carve` | Find embedded payloads; `--out` writes them | yes |
| `rules` | Match YARA rules (built-in subset, or `--yara` for yara-x) | yes |
| `capa` | Match Mandiant capa rules (needs a rules folder) | text |
| `diedb` | Detect It Easy database via embedded JS engine | yes |
| `similar` | ssdeep-style similarity against another file | text |
| `diff` | Diff against another PE | text |
| `batch` | Analyze every PE in a directory; JSON lines plus optional HTML | JSONL |
| `report` | Full report to HTML/Markdown/JSON | writes files |
| `case` | Case folder (IOC, STIX, YARA, summary, recovered layers) | writes files |
| `yara` | Generate a YARA rule from the file's strings | text |
| `yara-export` | Starter YARA rule from IOCs and hashes | yes (`{"rule": ...}`) |
| `known-good` | False-positive list: mark, unmark, ignore rules | text |
| `emulate` | Run the file in Don's own user-mode interpreter | yes |
| `vm-handoff` | Package the sample for the user's isolated offline VM | text |
| `vm-correlate` | Fold VM-run artifacts into the static picture | text |
| `dynamic` | Submit to the user's own CAPE server | needs config |
| `vt` | VirusTotal hash lookup, relations, upload | needs key |
| `ai-summary` | LLM summary of the static report | needs key |
| `live` | Network connections of *running* processes (not of the sample) | yes |

---

## Triage and verdict

### `don FILE triage`

One screen, any file type. This is the command to run first, and often the only one needed.

```sh
don suspect.exe triage
```

```text
TRIAGE
file type : Windows PE (x86-64 (AMD64))
true type : Windows PE executable (x86-64 (AMD64)) (from content, not the name)
size      : 2048 bytes
md5       : 1effb2ac42d186c176d6bd8847a01931
sha256    : 7717d0025c8d40fbd3b8c5bcf995a37c75918d7847e59ccf59229dbdd6b14449
compiler  : unknown [low confidence]
structure : normal (score 1)
rules     : clean (0/100)
yara-x    : no match from 107 bundled rule(s) (bundled: don-default.rules + die-yara-gpl.rules)
signature : unsigned
built     : 2020-07-04 04:05:20 UTC - plausible (can still be forged)
entry     : 0x1000 in section '.text'
version   : no version resource (common for malware and tiny tools)
imports   : 4 functions, 0 exports, TLS callbacks: no
indicators: 1 URL, 5 config values (see: ioc)
top reasons:
  [structure] malicious / benign: LOW SUSPICION (12 / 100, medium confidence, 1 behaviour signal(s) weighted, 0 benign offset(s))
  [structure] band low suspicion at 12/100: past 10 points, under 30
  [behavior/medium] run-key persistence
next steps:
  don sample/demo.exe behavior
  don sample/demo.exe packers
  don sample/demo.exe mitre
  don sample/demo.exe net
  don sample/demo.exe case --out DIR
static analysis only: the file was never run.
```

Fields vary by file type: PE, ELF, script, document, archive, Java, Python and unknown files each print their own middle block. Folder mode adds `--csv`, `--markdown`, `--min-score`, `-r`, `--explain`:

```sh
don /evidence/inbox triage --csv -r > sweep.csv
don /evidence/inbox triage --min-score 40
```

Bands: `CLEAN-LOOKING` (0), `LOW` / `LOW SUSPICION`, `SUSPICIOUS`, `HIGH`, `MALICIOUS`, `UNKNOWN` when the content could not be listed. The thresholds are not identical between the single-file and folder paths, and a folder sweep prints a different, lighter score than a single-file triage of the same file. Do not compare them; re-run the file individually before acting.

JSON keys: `fields` (a map of the printed lines), `verdict_level`, `reasons[] {severity,text}`, `next_steps[]`, `score`, `executed`. On a PE, `verdict_level` and `score` follow the *rules* line, not the `malicious / benign` reason - see `output-formats.md` before you branch on them.

### `don FILE why`

Prints the arithmetic behind the verdicts: rule weights, API capability contributions, packing score, type guess, and whether the file is on the known-good list.

```sh
don suspect.exe why
```

```text
Rules verdict: clean (0/100): sum of the weights of matched rules
  no rule matched

API capability score: 13/100 (moderate): capability present in the imports, not proof of use
  +5  anti-debug  (common capability only - half weight)
  +2  dynamic resolution  (common capability only - half weight)
```

Use it whenever a score looks wrong. `--json` is ignored; the output is text.

### `don FILE known-good`

The false-positive tool. Marks this exact file by SHA-256 so the finding is down-weighted, or ignores a named rule everywhere. Findings stay visible - nothing is hidden.

```sh
don tool.exe known-good --add --note "our own build agent"
don tool.exe known-good --list
don tool.exe known-good --ignore-rule ransomware_language
don tool.exe known-good --unignore-rule ransomware_language
don tool.exe known-good --export-list goodlist.txt
don another.exe known-good --import-list goodlist.txt
```

List file: `known_good.txt`, next to `don.conf` (`~/.config/don/known_good.txt` on Linux, `%APPDATA%\don\known_good.txt` on Windows). `--add`/`--remove` act on the file passed as `<FILE>`; `--list` prints the path and whether this file is on it.

### `don FILE hashes`

```sh
don suspect.exe hashes
```

```text
MD5    : 1effb2ac42d186c176d6bd8847a01931
SHA256 : 7717d0025c8d40fbd3b8c5bcf995a37c75918d7847e59ccf59229dbdd6b14449
imphash: 9f5c734e84126b8152bc7983d4cec6b1
auth   : 40345e4c3ff60d81b55d26fb24161ad42370f46dd986cdccff50a1d0edf42acb
         3 section(s), 2048 B extra data, 0 B certificate table (not hashed)
section hashes (SHA-256 of raw bytes):
  .text     ...
```

`auth` is the authentihash (what a signature covers). The extra line explains what was hashed and what was excluded; when a certificate table is declared, its bytes are excluded from the hash. `--json` keys: `md5`, `sha256`, `imphash`, `authentihash {sha256, header_bytes, sections_hashed, extra_bytes, certificate_table_bytes, note}`, `sections[]`.

### `don FILE info`

Everything except disassembly and pseudo-C, in one pass: headers, hashes, sections, imports, exports, PDB, resources, version info, manifest, certificates, TLS, relocations, packers, compiler, anomalies, behaviour, MITRE, IOCs. The default when no command is given.

```sh
don suspect.exe info
don suspect.exe            # identical
```

On a 58 MB binary this takes tens of seconds; on a normal sample it is near-instant. Prefer `triage` when you only need the verdict.

---

## PE structure

### `don FILE headers`

```sh
don suspect.exe headers
```

```text
Machine        : x86-64 (AMD64)
Bits           : 64
Type           : EXE/other
Subsystem      : Windows Console
Timestamp      : 2020-07-04 04:05:20 UTC (1593835520)  (can be forged / zeroed by the build)
Sections       : 3
Entry point RVA: 0x1000
Image base     : 0x140000000
Size of image  : 0x4000
Checksum       : 0x0
Linker version : 1.0
File flags     : ...
DLL flags      : ...
File size      : 2048 bytes, entropy 3.874
```

A `.NET assembly` note appears when the CLR header is present. JSON keys: `machine`, `bits`, `is_dll`, `timestamp`, `timestamp_utc`, `num_sections`, `entry_rva`, `image_base`, `subsystem`, `size_of_image`, `checksum`, `linker_version`, plus file flags and entropy.

### `don FILE sections`

```sh
don suspect.exe sections
```

```text
name          vaddr     vsize  raw_off raw_size flag   entropy
.text       0x1000    0x200    0x200    0x200 R-X       6.415
.rdata      0x2000    0x200    0x400    0x200 R--       4.988
.idata      0x3000    0x200    0x600    0x200 RW-       5.121
```

`flag` uses `R/W/X` letters; red (in the GUI) means writable plus executable. JSON is an array of `{name, virtual_address, virtual_size, raw_offset, raw_size, characteristics, flags, entropy, readable, writable}`.

### `don FILE imports` / `exports`

```sh
don suspect.exe imports
```

```text
KERNEL32.dll
    VirtualAlloc
    GetProcAddress
    IsDebuggerPresent
    CreateProcessW

(4 imports)
```

Delay-load imports follow in their own block, then an `IAT vs ILT` section listing DLLs whose binding differs or carries a timestamp (a bound-import marker). JSON: `{imports[] {dll,name,ordinal,iat_rva}, delay_imports[], delay_dlls[], import_bindings[]}`.

`don suspect.exe exports` prints `(0 exports)` or the export list. Unnamed imports are resolved through the bundled offline export catalogue (`data/export-catalogue.bin`) and the output says which provenance answered; an unresolved ordinal is reported as unresolved rather than guessed.

### `don FILE pdb`, `resources`, `tls`, `relocs`, `cert`

```sh
don suspect.exe pdb          # PDB path, GUID, age from the debug directory
don suspect.exe resources    # resource tree, version info, manifest
don suspect.exe tls          # TLS callbacks, which run BEFORE the entry point
don suspect.exe relocs       # relocation blocks, or "Relocations STRIPPED"
don suspect.exe cert         # certificate table + signed-digest check
```

`cert` is careful about what it claims: it parses the certificates, recomputes the signed digest, and prints `chain/RSA signature/timestamp NOT verified` when it cannot do more. Read `Digest check:` and the `FLAG:` lines; a `self-signed: yes` plus an expired `valid:` range is the usual fake-signing pattern. JSON: `cert` returns the certificate entries and the digest verdict.

### `don FILE loadconfig`, `exceptions`

```sh
don suspect.exe loadconfig   # security cookie, SEH table, Control Flow Guard flags
don suspect.exe exceptions   # .pdata RUNTIME_FUNCTION entries (x64)
```

Missing directories print `no load configuration: the load config data directory entry is zero` - common on small or hand-built binaries, not suspicious by itself.

### `don FILE overlay`, `entropy`, `timeline`, `compiler`, `anomalies`

```sh
don suspect.exe overlay      # "No overlay" or offset/size/entropy of the appended data
don suspect.exe entropy      # where the high-entropy windows are, 256-byte sliding window
don suspect.exe timeline     # compile stamp, Rich tool ids, certs, manifest, overlay
don suspect.exe compiler     # toolchain guess with evidence (rich header, linker, runtime strings)
don suspect.exe anomalies    # WX sections, odd entry point, high-entropy overlay, ...
```

`timeline` is the fastest way to date a build and spot a forged timestamp: it puts the compile stamp beside the certificate dates and the Rich-header tool ids, which have to agree for a file to be genuine. `compiler` shows its evidence; when nothing matches it says `unknown`, which is the honest answer rather than a guess.

---

## Data, strings and IOCs

### `don FILE strings`

```sh
don suspect.exe strings
don suspect.exe strings --min-len 10
```

```text
0x000400 ascii   http://c2.example.test/gate.php
0x00044a ascii   SOFTWARE\Microsoft\Windows\CurrentVersion\Run
0x000478 ascii   Global\{5E1A0C2B-DEMO-SAMPLE-MUTEX}
0x00067a ascii   VirtualAlloc
read: 13 string(s) of at least 6 character(s) from 2048 byte(s)
```

`--min-len <N>` default `6`. Both ASCII and UTF-16LE are extracted; each row gives the file offset, the encoding and the text. JSON: `{strings[] {offset,encoding,text}, stack_strings[]}`.

### `don FILE xstrings`

Tries all 255 single-byte XOR keys and reports strings that only appear once decrypted. This is how you find the C2 in a trivially obfuscated binary.

```sh
don suspect.exe xstrings
```

JSON is an array of hits with the key and the decoded string.

### `don FILE classify`

```sh
don suspect.exe classify
```

Groups strings into `registry_keys`, `file_paths`, `mutexes`, `user_agents`, `http_headers`, `emails`, `crypto_addresses`, `guids`, `base64_blobs`, `rot13_decoded`, `decoded_b64`, `hex_blobs`. Empty categories are omitted from the text and present as empty arrays in JSON. This is the fastest read on "what kind of program is this" - a wallet list and a browser-profile path say more than any score.

### `don FILE net`

```sh
don suspect.exe net
```

```text
Network-related imports (0):

URLs found in strings (1):
  http://c2.example.test/gate.php

IP addresses found in strings (0):
Domains found in strings (0):
Emails found in strings (0):

Endpoints: 1 found across 1 family:
  URL                  http://c2.example.test/gate.php                  [.rdata]
regions read: .text 512 bytes (executable), .rdata 512 bytes, .idata 512 bytes
static only: strings built or decrypted at runtime are invisible here.
```

JSON: `{network_imports[], iocs {urls,ips,domains,emails,encodings}, endpoints {endpoints,regions,families,candidates}, packed_verdict {...}}`.

Defanged or not: Don prints strings as they appear in the file. Do not click them.

### `don FILE ioc`

```sh
don suspect.exe ioc                  # JSON by default
don suspect.exe ioc --stix           # STIX 2.1 bundle
don suspect.exe ioc --json > iocs.json
```

The default output is JSON with `file_type`, `size`, `md5`, `sha256`, `imphash`, `urls`, `ips`, `domains`, `emails`, `crypto`, `config` (the config-style indicators), `mitre`. `--stix` emits a `bundle` of `indicator` objects with `spec_version: "2.1"`, each carrying its own `created`/`modified` stamps and a description saying the material is static evidence and not a verdict.

Works on PE, Java, script and unknown files. Feed the STIX bundle straight into a TIP; do not present it as a detection.

### `don FILE config-extract`

CAPE-style static config extraction: endpoints, mutexes, persistence keys, commands, base64 payloads - pattern based, no per-family decoders, nothing executed.

```sh
don suspect.exe config-extract
```

```text
5 config-style indicator(s) (static, pattern based, no per-family decoders):
  [base64 payload] 0x4be (ascii) TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAA... (59 bytes decoded)  - decodes to a PE (MZ header)
  [mutex / named object] 0x478 (ascii) Global\{5E1A0C2B-DEMO-SAMPLE-MUTEX}  - name prefix used by CreateMutex/CreateEvent
  [persistence key] 0x44a (ascii) SOFTWARE\Microsoft\Windows\CurrentVersion\Run  - autorun registry location
  [url] 0x400 (ascii) http://c2.example.test/gate.php  - hard-coded URL (possible download or C2 address)
  [user agent] 0x420 (ascii) Mozilla/5.0 (Windows NT 10.0; Win64; x64)  - hard-coded HTTP user agent
```

JSON is an array of `{kind, value, offset, encoding, note}`. Because it is pattern based it finds what is written down, not what a family computes at runtime; treat a miss as no evidence, not as clean.

---

## Capability and behaviour

### `don FILE apis`

```sh
don suspect.exe apis
```

```text
[common capability] 4 import(s) found in most modern executables - low signal on their own:
  KERNEL32.dll!IsDebuggerPresent   checks for a debugger
  KERNEL32.dll!GetProcAddress      resolves a function by name (hides imports)
  KERNEL32.dll!CreateProcessW      starts a new process
  KERNEL32.dll!VirtualAlloc        raw memory allocation (often shellcode staging)
```

Imports are grouped by capability: injection, anti-debug, anti-VM, crypto, enumeration, execution, dynamic resolution, memory allocation, persistence, networking. The `common capability` grouping matters - those APIs ship in nearly every modern executable and are deliberately down-weighted. JSON: `{hits[] {category,dll,function,why,common}, call_sites[]}`.

### `don FILE behavior`

```sh
don suspect.exe behavior
```

Each match carries a `severity` (`low`/`medium`/`high`), a `category`, a one-line description and the evidence. JSON is an array of `{category, name, evidence, explanation, confidence}`.

The word to keep in your report is **capability**: a hit means the file contains the means to do it.

### `don FILE mitre`

```sh
don suspect.exe mitre
```

```text
capability score: 13/100 (moderate)
T1055 Process Injection   KERNEL32.dll!VirtualAlloc, ...
T1622 Debugger Evasion    KERNEL32.dll!IsDebuggerPresent
```

JSON: `{techniques[] {technique,name,apis}, capability_score {score,level,contributions}}`. The score is built from imports, so it measures what the binary *can* do; say "suggests" in any report.

### `don FILE profile`

The heuristic "what is it and what does it do" pass, and the one to read when you have no idea what you are looking at.

```sh
don suspect.exe profile
don suspect.exe profile --emulate     # add the fake-environment trace from the interpreter
```

Reports type guesses with confidence and evidence, family guesses, encryption habits, where it writes, network strings, persistence strings, and what it does. `--emulate` adds what the emulator observed. JSON keys: `heuristic`, `packing`, `structure_read`, `imports_examined`, `strings_examined`, `type_guesses[] {label,confidence,evidence}`, `family_guesses[]`, `encryption[]`, `writes[]`, `network[]`, `persistence[]`, `does[]`.

Family guesses are leads. A family name is a hypothesis until the config, the crypto and the strings agree.

---

## Packers, protectors and unpacking

### `don FILE packed`

Heuristic packed/encrypted verdict with the reasons spelled out.

```sh
don suspect.exe packed
```

```text
level: normal  score: 1
reasons: ...
```

JSON: `{level, score, reasons[], opaque, threat {level,score,confidence,reasons,benign_signals,caveats,behaviours,signals,techniques,band_reason}, audit[] {check,measurement,points,reason}, not_measured[]}`.

`opaque: true` means the static picture cannot see the payload - the honest answer for an unknown crypter is "encrypted, statically opaque", never "nothing found". `audit` is the arithmetic; `not_measured` lists the checks that could not run, which is not the same as passing.

### `don FILE packers`

```sh
don suspect.exe packers
```

Identifies UPX, Themida, VMProtect, Enigma, ASPack, MPRESS, PECompact, FSG, Petite, NSPack, WinUpack, MEW, kkrunchy and others, with a confidence and the evidence (section names, markers, entry-point signature). Then prints a **stub section analysis**, **decode-key candidates** found in entry-point code, and a **decode preview**. `diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)` simply means the optional external cross-check is absent; the built-in detection still ran.

JSON: `{builtin[], stub_analysis[], key_candidates[], decode_preview[], die}`.

### `don FILE unpack`

Static unpacking for open and documented formats. Writes the result next to the original.

```sh
don suspect.exe unpack                       # -> suspect.exe.unpacked
don suspect.exe unpack --output out.exe
don suspect.exe unpack --emu                 # emulator-assisted, for custom stubs
don suspect.exe unpack --emu --steps 4000000
```

- UPX is decoded natively in Rust (NRV2B/2D/2E, LZMA, calltrick unfilter, scrambled `PackHeader`); the official `upx -d` is only a fallback.
- MPRESS is decoded end to end and its imports are rebuilt; proven on one real 2.12-2.19 LZMAT file, unproven on the LZMA stub variants.
- ASPack, PECompact, FSG, Petite, NSPack, WinUpack, MEW and kkrunchy get entry-point and import repair where the stub's transfer shape allows it - the code sections stay packed and the output says so.
- Commercial protectors (Themida, VMProtect, Enigma, Denuvo, HWID licensing) are **not** unpacked. Don detects them and says it did not unpack them.

`--emu` is the general path: the stub runs inside the interpreter, Don watches for the first executed byte inside memory the stub wrote, dumps the image, rebuilds a PE (with a real import directory) and re-reads it. Output files: `<name>.recovered1.exe`, `2`, `3` for further layers, and `<name>.rebuilt.exe` for an image rebuilt from the live dump.

`--steps <N>` default `20000000` is an *initial* budget: while the stub is still writing memory the emulator may raise it up to 5x and never above `100000000`. The report always states the budget it actually ran.

Nothing is ever executed on the host. `--json` is ignored here: this command prints text even with `--json`, so parse the written files and the printed verdict instead.

### `don FILE decode`

Auto-decodes an unknown payload: zlib, gzip, raw deflate, LZMA, base64, hex, single-byte and repeating-key XOR (including a repeating key under a single-byte one), RC4, AES-128/192/256 in ECB/CBC/CTR, ChaCha20, TEA/XTEA/XXTEA - layer after layer, with the key it found.

```sh
don suspect.exe decode
don suspect.exe decode --out recovered.bin
```

```text
decoded 1 layer(s) from section .data +0x510:
  layer 1: aes-128-ctr counter=0 key 000102...0f  2288 -> 2288 bytes  (confidence 120)
recovered: PE image (2288 bytes)
  it is a Windows program: 2 section(s), 0 import(s)
  indicators:
    - http://c2.evil.tech/gate.php
(decoded in memory and re-read statically; nothing was executed)
```

Keys come from the file itself: text strings, byte windows anywhere in the image, and the bytes around the payload. Bounded in time and depth. JSON: `{region, layers[] {method,key,in,out,confidence}, artifact {kind,size,indicators,strings}, gave_up}`. A key that is only derived at runtime cannot be recovered this way, and the command says `nothing decoded` rather than inventing one.

### `don FILE crypto`

Constant-table and API-import identification: AES, SHA-256, MD5, ChaCha, base64, crypto API imports.

```sh
don suspect.exe crypto
```

A hit means the tables or the APIs are present, not that anything is encrypted. JSON is an array of matches with the algorithm, the evidence and the location.

### `don FILE ransom`

```sh
don suspect.exe ransom
```

Reports extension, note, crypto scheme, recovery sabotage, targets, payment and deadline - each with evidence - and states `HEURISTIC - static evidence, not a verdict`. A miss prints `no ransomware signals found (a miss is not proof of safety)`. JSON: `{heuristic, present, variant, severity, platform, extension[], note[], crypto_scheme[], anti_recovery[], targets[], payment[], deadline[]}`.

---

## Code

### `don FILE disasm`

```sh
don suspect.exe disasm                       # entry point
don suspect.exe disasm --func 0x140001250
don suspect.exe disasm --func entry_point    # a name the disassembler recovered
don suspect.exe disasm --all
```

```text
; function entry_point @ 0x140001000  (1 blocks)
loc_140001000:
  0x140001000  33c0                     xor eax, eax
  0x140001002  c3                       ret
```

`--func` accepts a hex VA, an RVA, a `sub_<hex>` label, or a name the disassembler itself recovered (`entry_point`, `fn_...`). It does **not** resolve import names: `--func CreateFileW` answers `Error: unknown function 'CreateFileW'`. JSON is an array of `{name, start, blocks}`.

### `don FILE functions`

```sh
don suspect.exe functions
don suspect.exe functions --max 2000
don suspect.exe functions --with-apis
```

```text
0x0140001000  entry_point                     1 blocks      2 insns
(1 functions via recursive descent; indirect calls are not followed)
```

`--max <N>` default `500`. `--with-apis` keeps only functions that reference an interesting API - the fastest way to find the interesting ten functions in a large binary. Text only; `--json` is ignored.

### `don FILE graph` / `callgraph` / `xrefs` / `switches` / `deadcode`

```sh
don suspect.exe graph --func 0x140001250
don suspect.exe graph --func 0x140001250 --dot > fn.dot
don suspect.exe callgraph --dot > all.dot
don suspect.exe xrefs
don suspect.exe xrefs --to 0x140003000 --max 200
don suspect.exe switches
don suspect.exe deadcode
```

`--dot` emits Graphviz. `xrefs --max` and `callgraph --max` default to `500`. `deadcode` reports executable bytes that no discovered function covers - packed or virtualized code shows up here. All five honour `--json`.

### `don FILE pseudo`

Approximate pseudo-C with structure recovery (if/while, stack variables, call arguments). Not decompilation: types are guesses, and the code is an approximation of the machine code.

```sh
don suspect.exe pseudo
don suspect.exe pseudo --func 0x140001250
don suspect.exe pseudo --out recovered_c      # every function: one .c each + all_functions.c + index.txt
```

```text
// entry_point @ 0x140001000
void entry_point(void) {
    eax = 0;
    return rax;
}
```

`--out` writes `fn_<va>_<name>.c`, `all_functions.c` and `index.txt`. Text only; `--json` is ignored.

---

## Other file formats

### `don FILE il` / `dotnet` (.NET)

```sh
don sample.exe il                 # CIL method bodies as pseudo-C#
don sample.exe il --raw           # instruction listing
don sample.exe dotnet             # metadata streams, identifier names, string literals
```

On a native PE both answer `not a .NET file: no CLR header (data directory 14 is absent or zero) ...`. `dotnet` does not decompile IL; use `il` for that.

### `don FILE decompile` (Java)

```sh
don sample.jar decompile
don sample.class decompile --raw
```

Pseudo-source from bytecode, or the instruction listing with `--raw`. `no readable .class files` means the input had none.

### `don FILE py` (Python)

```sh
don sample.exe py                 # PyInstaller archive listing + .pyc to pseudo-source
don sample.exe py --raw           # opcode listing
```

`not a PyInstaller archive or .pyc file` means the input is neither.

### `don FILE deobf` (scripts)

Peels obfuscation layer by layer and prints the readable text of each layer.

```sh
don sample.ps1 deobf
don sample.js deobf
```

On a PE it refuses politely and names the commands that do apply. Text only.

### `don FILE elf`

```sh
don /evidence/bin.elf elf
```

```text
ELF ELF64, DYN (shared object / PIE), x86-64, entry 0x1950
hardening : PIE yes, NX yes, RELRO yes + BIND_NOW, stack canary yes, FORTIFY 3
libc      : glibc (dynamic loader)
needed (1): libc.so.6
sections (30): ...
```

Dependencies, RPATH checks, hardening flags, symbols, per-section entropy. Text only; `--json` is ignored here even though `triage` on the same file does emit JSON.

### `don FILE archive`

Scans every file inside a ZIP-family container in memory and triages each one. Nothing is written to disk and nothing is executed.

```sh
don evidence.zip archive
don evidence.zip archive --json
```

```text
ARCHIVE SCAN: evidence.zip (ZIP, extracted and scanned in memory only - nothing executed, nothing written to disk)
entries   : 1 scanned
triaged   : 1 of 1 entry(ies) put through the triage rules, 0 not scanned (encrypted, over the size cap or over the entry limit)
overall   : CLEAN-LOOKING (worst verdict found inside)
```

JSON: `{container, entries_scanned, entries_triaged, entries_total, truncated, findings[], entries[] {path,size,true_type,verdict,flags,children}, worst}`. `worst` is the verdict to report. Encrypted or oversized entries are counted as not scanned - say so rather than implying they were clean.

### `don FILE asar`

```sh
don app.asar asar
don app.asar asar --extract /tmp/app_asar
```

Lists the archive; `--extract DIR` writes every file out. `--extract` is the one place this command writes to disk, and it is explicit.

### `don FILE carve`

Finds embedded PE, ZIP, gzip, RAR, 7z, CAB, ELF, OLE2, PDF, LNK, DEX and Java class payloads, plus base64-wrapped and single-byte-XOR PEs.

```sh
don dropper.exe carve
don dropper.exe carve --out /tmp/carved      # writes each payload as .bin
```

The file itself is not counted as its own payload. JSON: an array of hits with offset, kind, size and confidence.

---

## Detection rules

### `don FILE rules`

Matches YARA rules with a built-in subset engine, or with the real YARA engine (`yara-x`) when you pass `--yara`.

```sh
don suspect.exe rules                        # bundled rule set
don suspect.exe rules --list                 # what the bundled set contains, with weights
don suspect.exe rules my.yar                 # one rule file
don suspect.exe rules --dir ./rules          # every .yar/.yara under a folder
don suspect.exe rules --dir ./rules --yara   # compile with yara-x instead
```

The bundled set is the heuristic rules plus community material (signature-base DRL-1.1, Elastic 2.0) and is reported by `triage` as `yara-x: N of M bundled rule(s) matched`. `--list` prints `weight  name  description` rows (`high`, `warn`, `info`).

JSON: `{verdict, weight, matches[]}`.

Two behaviours worth knowing before you script it:

- The subset engine rejects files it cannot parse as rules, including plain `#` comments: `Error: rules file: content outside a rule: ...`. Use `--yara` for real rule files.
- With `--yara`, one invalid rule in a folder aborts the run (`error[E009]: unknown identifier ...`) - the message names the file and line. Trim the offending file rather than fighting it.

### `don FILE capa`

Matches Mandiant capa rules (YAML).

```sh
don suspect.exe capa --rules /path/to/capa-rules
don suspect.exe capa --rules /path/to/capa-rules --list
```

The release archive does **not** ship a capa rules folder, and without one the command fails with `Error: no capa rules found under rules/capa ()`. Clone `mandiant/capa-rules` and point `--rules` at it. Matching is static and partial: the run reports how many rules loaded and how many were skipped because they need a feature this build cannot compute (for example dynamic or debug features). JSON is not emitted; the output is text.

### `don FILE diedb`

Runs the bundled Detect It Easy PE scripts (packers, protectors, compilers, linkers, installers) in an embedded JavaScript engine. Nothing from the analysed file is executed.

```sh
don suspect.exe diedb
don suspect.exe diedb --stats
```

`--stats` prints script coverage and, importantly, which host functions are missing:

```text
scripts: 1132 total, 1098 ran, 34 failed
  missing host function PE.getCompilerVersion: 2 scripts
```

A failed script means that one signature did not run, not that the file is clean. JSON: `{results[] {kind,name,version,options,script,evidence}, scripts_total, scripts_ran, scripts_failed, unsupported_natives[], errors[], entry {ep_offset,ep_rva,ep_va,ep_section,overlay_offset,overlay_size}}`.

---

## Reports and exports

### `don FILE report`

The full self-contained report. At least one output must be given.

```sh
don suspect.exe report --html report.html
don suspect.exe report --md report.md
don suspect.exe report --html report.html --md report.md --json-file report.json
don suspect.exe report --vt                 # also a VirusTotal hash lookup (needs a saved key)
don suspect.exe report --mode dynamic --yes # static + CAPE dynamic in one report
don suspect.exe report --vm-artifacts /evidence/vmrun
```

Without an output flag it fails with `Error: give --html <file>, --md <file> and/or --json-file <file>`. It prints one `wrote ...` line per file. The JSON file is the machine contract - see `output-formats.md` for its key list. The HTML is self-contained (no external assets), so it can be mailed or attached to a ticket.

### `don FILE case`

Writes a case folder - the thing to hand to another analyst.

```sh
don suspect.exe case --out /cases/2026-12-18-sample
don suspect.exe case --out /cases/x --single /cases/x.html
don suspect.exe case --out /cases/x --unpack
```

```text
wrote 5 files to /cases/2026-12-18-sample: ioc.json, stix.json, rule.yar, report.html, SUMMARY.txt
```

`--single FILE` writes one self-contained HTML instead of the folder. `--unpack` also runs the interpreter and includes what it recovered. The sample itself is not copied into the folder. Note that `--out` is required even when `--single` is used.

### `don FILE yara` and `yara-export`

Two different generators:

```sh
don suspect.exe yara          # rule built from the file's static strings, printed as YARA text
don suspect.exe yara-export   # starter rule from IOCs and hashes; --json gives {"rule": "..."}
```

Both are triage material that a human must review and test against clean files before use - the rule header says so itself. `yara` is text only; `yara-export` honours `--json`.

---

## Batch, comparison, sweep

### `don DIR batch`

```sh
don /evidence/samples batch
don /evidence/samples batch --html-file batch.html
don /evidence/samples batch --baseline yesterday.jsonl > today.jsonl
```

One JSON object per file on stdout (JSON lines), plus a summary line and an optional HTML table. Each object carries `file`, `signed`, `digest_matches`, `payloads`, `md5`, `sha256`, `verdict`, `verdict_score`, `capability_score`, `toolchain`, `packers[]`, `packer_hits[]`, `imports`, `urls`, `ips`, `domains`.

`--baseline` takes earlier output and marks files `new` / `changed` / `unchanged` by SHA-256 and lists removed ones - that is how you keep a malware zoo or a build output folder under watch without re-reading everything by hand.

Passing a file instead of a directory fails with `Error: cannot read directory <file> ... Not a directory (os error 20)`.

### `don FILE similar OTHER`

```sh
don suspect.exe similar known_good.exe
```

```text
ssdeep  suspect.exe  48:TBPhCOt6DPhv0:tdt6DPhM
ssdeep  known_good.exe  768:lNPyqiaSF91tldVNF91...
similarity: 0/100
```

Fuzzy-hash similarity, useful for "is this a rebuild of something I already have". Text only.

### `don FILE diff OTHER`

```sh
don suspect.exe diff older_version.exe
```

Diffs imports, exports, sections, IOCs, toolchain and verdict. Identical content short-circuits to `identical files (same SHA-256)`. This is the fastest answer to "what changed in this new build". Text only.

---

## Runtime: interpreter and VM paths

### `don FILE emulate`

Runs the file inside Don's own user-mode interpreter: x86-64 decoded and interpreted instruction by instruction, with a fake Windows API layer for files, registry and network. It never runs natively.

```sh
don suspect.exe emulate
don suspect.exe emulate --steps 5000000
don suspect.exe emulate --trace
don suspect.exe emulate --watch-addr 0x140005000 --watch-stop 4
don suspect.exe emulate --asm 0x140001000:32 --dump 0x140005000:64
don suspect.exe emulate --watch-reg eax
```

```text
emulation stopped: returned from entry point (clean exit)
3 instructions executed, 0 API calls observed
stack: esp stayed between 0x1fff00 and 0x1fff08, always inside the thread stack 0x100000..0x200000
```

| Flag | Meaning |
|---|---|
| `--steps <N>` | Max instructions. Default `1000000`. |
| `--trace` | Last 256 instructions before the stop, with disassembly and registers (stderr). |
| `--trace-at <VA>` | Last executions of one address instead of the last steps. |
| `--trace-copy` | With `--trace`, one line per string-copy instruction. |
| `--asm <VA:COUNT>` | Disassemble COUNT instructions at VA in the live image at the stop. |
| `--dump <VA:LEN>` | Dump LEN bytes at VA from the live image at the stop. |
| `--watch-addr <VA>` | Every read and write of one address, with step and rip. |
| `--watch-reg <NAME>` | Every change of one register. |
| `--watch-stop <N>` | Stop after N writes to the watched address. |
| `--prov-depth <N>` | Writes kept in the provenance ring (default `8192`). |

The environment variable `DON_EMU_TRACE=1` prints the last 40 executed addresses with register state, and `DON_EMU_TRACE_FROM=0x...` captures the first 256 steps from an address instead. Both go to stderr and are the practical way to see why a stub stopped.

Coverage is a documented subset. Unsupported instructions stop the run with a message, and the model differs from Windows in known places (the initial thread frame is zeroed, for example). `references/limitations.md` lists them.

### `don FILE vm-handoff`

Packages the sample for a VM the user controls and never touches the VM itself. Requires an explicit confirmation flag every time.

```sh
don suspect.exe vm-handoff --i-have-an-isolated-offline-vm
don suspect.exe vm-handoff --i-have-an-isolated-offline-vm --out /evidence/handoff
```

Without the flag it prints the six-point isolation checklist and `refused: explicit confirmation is required before each hand-off`. With it, it writes `<name>.vmhandoff/` containing `sample.bin`, `MANIFEST.sha256` and `README.txt`.

Only use this when the user has an isolated VM with networking off. Do not pass the confirmation flag on someone else's behalf.

### `don FILE vm-correlate`

```sh
don suspect.exe vm-correlate --artifacts /evidence/vmrun
```

Folds artifacts the user exported from their own VM run (Process Monitor CSV, Regshot, dropped files) into the static picture: what the run confirmed, what only the run saw, and which static strings were never touched. Read-only, and it needs `--artifacts`.

### `don FILE live`

```sh
don suspect.exe live
```

```text
2 live connections (running processes; the analyzed file was NOT executed):
pid      process                  proto  local                  remote                 state
```

This lists network connections of processes **already running on this machine**. The analysed file is not run and is not necessarily related to any of them. Do not present it as evidence about the sample.

### `don FILE dynamic`

Submits the file to a CAPEv2 server the user hosts, polls it and fetches the report. Don never runs the file locally.

```sh
don suspect.exe dynamic --test                       # connection and token check only
don suspect.exe dynamic --discover --port 8000       # look for a CAPE on this host/LAN
don suspect.exe dynamic --yes --server http://192.168.56.10:8000 --token TOKEN
don suspect.exe dynamic --task 1234                  # collect an already-submitted task
don suspect.exe dynamic --yes --shots /evidence/shots --json-file dyn.json
```

| Flag | Meaning |
|---|---|
| `--server <URL>` | Server URL. Default: `cape_url` from the config file. |
| `--token <T>` | API token. Default: `DON_CAPE_TOKEN` env var or `cape_token` from the config file. |
| `--machine <NAME>` | Analysis VM name (optional). |
| `--max-wait <SEC>` | Give up after this many seconds. Default `1800`. |
| `--task <ID>` | Collect an existing task instead of uploading. No upload, no `--yes`. |
| `--shots <DIR>` | Save the guest's screenshots (PNG) here. |
| `--test` | Test connection and token only. Nothing is uploaded. |
| `--discover` / `--port <N>` | Look for a CAPEv2 on this machine and the local network. Port default `8000`. |
| `--json-file <F>` | Write the summarized result as JSON. |

Without a configured server it fails with `Error: no CAPE server configured: use --server URL or set cape_url in ...don.conf` - that check runs before the `--yes` check, so the first error you see is the missing server. Uploading is a real disclosure of the sample to that server: get the user's agreement first, and only pass `--yes` when they have given it.

---

## Integrations that need the user's credentials

### `don FILE vt`

VirusTotal. A lookup sends only the SHA-256; only `--upload` sends the file.

```sh
echo "$VT_KEY" | don suspect.exe vt --set-key    # store the key (reads stdin)
don suspect.exe vt                               # hash lookup
don suspect.exe vt --relations                   # contacted domains/IPs, dropped files
don suspect.exe vt --upload --yes                # upload the file itself
don suspect.exe vt --forget-key                  # delete the stored key
```

Key resolution: `DON_VT_KEY` or `VT_API_KEY` env var first, then `vt_key.txt` next to `don.conf`. Without one: `Error: no VirusTotal API key. Save one with: echo YOUR_KEY | don FILE vt --set-key (or set DON_VT_KEY)`. Keys are never printed back. Free VirusTotal keys are rate-limited; Don makes one request per invocation and reports what the API answered rather than retrying.

### `don FILE ai-summary`

Sends the static report text to the user's chosen LLM provider and prints a summary.

```sh
echo "$KEY" | don suspect.exe ai-summary --provider openrouter --model nvidia/nemotron-3-ultra-550b-a55b:free --set-key
don suspect.exe ai-summary --provider openrouter --model nvidia/nemotron-3-ultra-550b-a55b:free
don suspect.exe ai-summary --provider openai --model gpt-4.1 --base https://api.example.com/v1
don suspect.exe ai-summary --provider anthropic --model claude-sonnet-4-5
don suspect.exe ai-summary --provider gemini --model gemini-2.5-pro
don suspect.exe ai-summary --provider openrouter --model x --forget-key
```

`--provider` and `--model` are both required (`--base` only for an OpenAI-compatible endpoint). Keys are stored locally as `ai_key_<provider>.txt` next to `don.conf`; on Windows they are protected with DPAPI, elsewhere they are plain files with an in-app warning. The model id is used exactly as written - there is no paid fallback.

Report text leaves the machine, so this is a disclosure: the user must have agreed to it. Never run it on a sample whose contents they have not cleared for that provider.

---

## Where the README and the binary differ

The README is the long-form manual and is mostly accurate. These are the places the shipped binary is the better source:

- The README's command tables describe the same 71 commands, but flags and defaults are only authoritative in `don help <command>` - they changed between builds (for example `unpack --steps` and the emulator watch flags are newer than the first published README text).
- `--json` is not universal. `functions`, `pseudo`, `why`, `yara`, `unpack`, `known-good`, `vm-handoff`, `elf`, `il`, `dotnet`, `decompile`, `py`, `deobf`, `asar`, `capa`, `similar`, `diff` and `vm-correlate` print text even when `--json` is passed. The index table above marks each one.
- `case --out` is mandatory even when `--single` is used; the README presents `--single` as an alternative output.
- `capa` needs a rules folder the release does not ship, so the command as documented in the README cannot run from a plain release install.
