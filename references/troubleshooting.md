# Troubleshooting

Every entry below is a message Don 2.0.2 actually prints, or a failure that was reproduced while writing this skill. Symptom, cause, fix.

## Install and startup

### `gui failed: winit EventLoopError: ... neither WAYLAND_DISPLAY nor WAYLAND_SOCKET nor DISPLAY is set`

You ran `don` with no arguments. With no arguments Don tries to open the GUI. **Fix:** always pass a file and a command - `don sample.exe triage`. On a headless box use the CLI only; `don-gui` cannot run without a display.

### The binary does not start at all: `version 'GLIBC_2.35' not found`

The released Linux build needs glibc **2.35 or newer** (Ubuntu 22.04+, Debian 12+, Fedora 36+, RHEL 9+). Older distributions and musl systems (Alpine) cannot load it. **Fix:** run it on a supported distribution or container, or build from source (`cargo build --release --no-default-features`).

```sh
ldd --version | head -n 1     # what this machine has
ldd ./don | head             # what the binary wants
```

### `error while loading shared libraries: liblzma.so.5: cannot open shared object file`

The LZMA support links against the system `liblzma`. **Fix:** install it (`apt install liblzma5`, `dnf install xz-libs`, `apk add xz-libs` - the last one only helps if glibc is also present, which on Alpine it is not).

### Windows: SmartScreen blocks `don.exe`, or the endpoint agent deletes it

The binaries are unsigned and they are a malware analysis tool, so they look exactly like what they analyse. **Fix:** check Windows Security protection history, restore the file, and add an exclusion for the install directory if the policy allows it. Verify the checksum first (`Get-FileHash don-windows-x86_64.zip -Algorithm SHA256`), then unblock: `Unblock-File .\don.exe`. Never disable protection machine-wide to run a tool.

### The installer cannot read the GitHub API

`install.sh: could not read https://api.github.com/...` - either the tag does not exist, the network or proxy blocks it, or the unauthenticated rate limit (60 requests/hour per IP) is exhausted. **Fix:** set `GITHUB_TOKEN` in the environment, check the tag at <https://github.com/857seif/don-pe-analyzer/releases>, or download the archive by hand (`references/install.md`).

### `No release asset matches this machine (linux/aarch64)`

Only `don-linux-x86_64.zip` and `don-windows-x86_64.zip` are published. There is no arm64 and no macOS build. **Fix:** build from source, or run the released build under emulation in a matching container. Do not hand-edit the asset name - the installer will not find it, and a wrong-architecture binary fails at startup.

## Invocation

### `error: unexpected argument 'bogus' found` (exit 2)

The command does not exist, or the argument order is wrong. The file is a positional that must come **first**: `don <FILE> <COMMAND>`. `don triage sample.exe` is not valid. **Fix:** `don sample.exe triage`; `don --help` lists all 71 commands.

### `error: the following required arguments were not provided: --out <OUT>`

`case` needs `--out` even when you also pass `--single`. **Fix:** `don sample.exe case --out /cases/x --single /cases/x.html`.

### `error: the following required arguments were not provided: --provider <PROVIDER> --model <MODEL>`

`ai-summary` will not pick a provider or a model for you. **Fix:** name both, e.g. `--provider openrouter --model <exact-model-id>`.

### `error: the following required arguments were not provided: <OTHER>` / `--artifacts <ARTIFACTS>`

`similar` and `diff` need a second file; `vm-correlate` needs `--artifacts DIR`. **Fix:** supply it. `don new.exe diff old.exe`, `don f.exe vm-correlate --artifacts /evidence/vmrun`.

### `Error: give --html <file>, --md <file> and/or --json-file <file>`

`report` writes files and has no console mode. **Fix:** name at least one output.

### `Error: cannot read directory sample/demo.exe ... Not a directory (os error 20)`

`batch` takes a directory, not a file. **Fix:** `don /evidence/samples batch`, or use `triage` for a single file.

### `Error: cannot read nope.exe ... No such file or directory (os error 2)`

Path problem, or the file is locked by another process. **Fix:** check the path and permissions; on Windows close whatever holds the file.

## Missing configuration

### `Error: no VirusTotal API key. Save one with: echo YOUR_KEY | don FILE vt --set-key (or set DON_VT_KEY)`

No key configured. **Fix:** store one with `--set-key` (it reads stdin), or export `DON_VT_KEY` / `VT_API_KEY`. The key is written to `vt_key.txt` next to `don.conf` and is never printed back. Free VirusTotal keys are rate-limited - one lookup per invocation, and a 429 from the API is reported, not retried.

### `Error: no CAPE server configured: use --server URL or set cape_url in ~/.config/don/don.conf`

`dynamic` (and `report --mode dynamic|both`) needs a CAPEv2 the user hosts. This check runs **before** the `--yes` check, so the missing server is the first error you will see. **Fix:** `don f.exe dynamic --discover` to look for one on the local network, or pass `--server` and `--token`. Never pass `--yes` for someone else's sample.

### `Error: no capa rules found under rules/capa ()`

The release does not ship a capa rules folder. **Fix:** clone `mandiant/capa-rules` and pass `--rules /path/to/capa-rules`. Without it, `capa` cannot run at all - this is a packaging gap, not a bug in your invocation.

### `diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)`

Optional external cross-check. Detection already ran with the built-in database. **Fix:** ignore it, or set `DON_DIEC` / `diec_path` in `don.conf` if a Detect It Easy binary is available.

### Where the config lives

| Platform | Path |
|---|---|
| Windows | `%APPDATA%\don\don.conf` |
| Linux / macOS | `~/.config/don/don.conf` |
| Fallback | `don.conf` next to the executable |

Keys in the file: `upx_path`, `diec_path`, `theme`, `cape_mode`, `cape_url`, `cape_token`, `cape_machine`. Beside it: `vt_key.txt`, `ai_key_<provider>.txt`, `known_good.txt`. Environment overrides: `DON_UPX`, `DON_DIEC`, `DON_CAPE_TOKEN`, `DON_VT_KEY`/`VT_API_KEY`, `DON_EMU_TRACE`, `DON_EMU_TRACE_FROM`.

## Rules and detection

### `Error: rules file: content outside a rule: # don YARA-lite rules (subset) ...`

The built-in subset engine rejects a file it cannot parse as rules - a `#` comment line is enough. **Fix:** use `rules --dir <folder> --yara` for real rule files, or strip comments from the file you pass positionally.

### `Error: community-rules.yar: error[E009]: unknown identifier 'new_file'` (with `--yara`)

One invalid rule aborts the whole yara-x compile. The message names the file and line. **Fix:** remove or fix that one rule file, then re-run; there is no "skip bad rules" flag.

### `capa`: `N rule(s) matched (620 loaded, 89 skipped: needs a feature this build cannot compute)`

Normal and honest: some capa rules need features (dynamic behaviour, debug info) that a static-only build cannot produce. **Fix:** nothing - quote the skipped count when you report, so nobody reads the misses as clean.

### `diedb --stats`: `scripts: 1132 total, 1098 ran, 34 failed / missing host function PE.getCompilerVersion`

Individual DIE scripts need host functions this build does not provide. Those signatures did not run. **Fix:** nothing; do not treat a missing script as a negative result.

### A file scores `MALICIOUS 100/100` and it is obviously benign

Usually the file *contains* detection text - Don's own 58 MB binary matches 26 of its own bundled rules and scores 100/100. **Fix:** `don file why` to see the arithmetic, `don file rules` to see which rules matched, then `don file known-good --add --note "..."` to record it locally. Never use the known-good list to make someone else's report look cleaner.

### `triage` says `CLEAN 0` in a folder sweep but `LOW SUSPICION 12/100` for the same file

Two different scoring paths. The folder sweep is lighter and is meant for finding candidates. **Fix:** re-run the file individually and quote that result.

## Analysis surprises

### `unpack` prints `no known packer detected (try 'unpack --emu' ...)`

Not an error. Either the file is not packed, or the packer is custom. **Fix:** `don f.exe unpack --emu` for a generic recovery attempt, or `decode` if there is an encrypted blob with no stub to follow.

### `unpack --emu` reports `not recovered`

The stub did not produce a usable image inside the budget. **Fix:** raise `--steps`, and read the printed budget (the emulator may raise it up to 5x, never above 100,000,000). Add `DON_EMU_TRACE=1` to see the last 40 executed addresses with registers, or `DON_EMU_TRACE_FROM=0x...` to capture the first 256 steps from an address. If it still fails, the answer is dynamic analysis - say that rather than trying again with a bigger number.

### `emulate` stops almost immediately with an unsupported instruction

The interpreter models a documented subset of x86-64. An instruction it cannot decode ends the run. **Fix:** none - record where it stopped and what the sample needed. This is a model limit, not a property of the file.

### A stub reads zeros where Windows would give it an address

The emulator's initial thread frame is zeroed: no command line, no environment block, no loader return address. A stub that computes a pointer from that frame faults at a nonsense address. **Fix:** recognise the shape (a read at or above the initial stack pointer `0x1fff00`) and do not report it as a sample defect.

### `elf`, `il`, `dotnet`, `py`, `decompile`, `deobf`, `asar`, `archive` refuse the file

Each is format-specific and says so, usually naming the commands that do apply. Examples: `ELF analysis: not an ELF file (2048 byte(s) read, ELF signature missing)`; `not a .NET file: no CLR header (data directory 14 is absent or zero)`; `deobf: this is a Windows PE file, not a script. ... for a PE, the commands that read it are: profile, packed, unpack, pseudo, sections.` **Fix:** read the suggested command, or start from `triage`, which decides the type from content.

### A command is slow on a large file

`info`, `triage` and `report` do a full pass. On a 58 MB binary that took about a minute here. **Fix:** run `triage` first, then only the specific commands you need; avoid `disasm --all` and `pseudo --out` on huge binaries unless you mean it.

### `triage --json` says `CLEAN 0` while the text says `LOW SUSPICION 12/100`

Known trap. On a PE the JSON's `verdict_level` and `score` are derived from the `rules` line, because the converter reads the text output and a PE prints no `verdict :` line. The real structure verdict lives in `reasons[].text` as `malicious / benign: ...`. **Fix:** read that reason, or use `report --json-file` and its `.verdict` object, which is computed directly.

### `--json` produced text

Some commands ignore it (`functions`, `pseudo`, `why`, `yara`, `unpack`, `known-good`, `vm-handoff`, `vm-correlate`, `elf`, `il`, `dotnet`, `decompile`, `py`, `deobf`, `asar`, `capa`, `similar`, `diff`). **Fix:** use the text, or use a JSON-emitting command for the same fact - `ioc` instead of `net` text, `report --json-file` for a full machine record. The full table is in `output-formats.md`.

### An empty result reads like a clean result

`vt` with no key, `capa` with no rules, `dynamic` with no server and `report` with no output flag all fail rather than lie, but a *successful* run with nothing to say prints `no ... found`. **Fix:** always distinguish "ran and found nothing" from "did not run". Check the exit code and read the first line of output.

## Reporting mistakes to avoid

- Do not turn a score into a verdict in your own words: `MALICIOUS 100/100` is Don's arithmetic, and `why` shows it can be wrong.
- Do not say "clean" - Don says `CLEAN-LOOKING` and means "no known bad pattern found".
- Do not say "no C2" when `net` printed nothing; say "no endpoints in the strings Don could read".
- Do not say "not packed" when `packers` printed nothing; say "no packer signature matched", and check `packed` and `entropy` before concluding.
- Do not quote pseudo-C as source. Quote disassembly with an address.
