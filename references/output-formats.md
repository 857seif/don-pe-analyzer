# Output formats

Everything an agent needs to parse Don without guessing. Shapes below were produced by running Don 2.0.2 on a PE sample and reading the JSON back.

## Text vs JSON

`--json` is a global flag, accepted before or after the command. It is **not** universal:

| Emits parseable JSON | Emits text even with `--json` |
|---|---|
| `info`, `triage`, `hashes`, `headers`, `sections`, `imports`, `exports`, `pdb`, `resources`, `tls`, `relocs`, `cert`, `loadconfig`, `exceptions`, `overlay`, `entropy`, `timeline`, `compiler`, `anomalies`, `strings`, `xstrings`, `classify`, `net`, `ioc`, `config-extract`, `apis`, `behavior`, `mitre`, `profile`, `packed`, `packers`, `decode`, `crypto`, `ransom`, `disasm`, `graph`, `callgraph`, `xrefs`, `switches`, `deadcode`, `archive`, `carve`, `rules`, `diedb`, `yara-export`, `emulate`, `live` | `functions`, `pseudo`, `why`, `yara`, `unpack`, `known-good`, `vm-handoff`, `vm-correlate`, `elf`, `il`, `dotnet`, `decompile`, `py`, `deobf`, `asar`, `capa`, `similar`, `diff` |

`case`, `report`, `batch` write their own files (see below). `vt`, `ai-summary`, `dynamic` need credentials or a server before they emit anything.

When a command prints text under `--json`, the exit code is still 0 and stdout is still the report - a parser that assumes JSON will crash on it. Check the first non-space character, or branch on the command.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Command ran. Findings do not change this. |
| 1 | Runtime error, message on stderr as `Error: ...` |
| 2 | Usage error from clap (`error: the following required arguments were not provided: ...`) |

## Common JSON shapes

### `triage`

```json
{
  "fields": {"file type": "...", "true type": "...", "size": "...", "md5": "...", "sha256": "...",
             "compiler": "...", "structure": "...", "rules": "...", "yara-x": "...", "signature": "..."},
  "verdict_level": "MALICIOUS",
  "score": 100,
  "reasons": [{"severity": "structure", "text": "..."}],
  "next_steps": ["don FILE behavior", "..."],
  "executed": false
}
```

`fields` is a map of exactly the lines the text output prints, so anything you can read you can also parse. `reasons[].text` is what you quote.

**Read this before trusting `verdict_level` on a PE.** The JSON is produced by parsing the text output, and `verdict_level`/`score` are taken from the `verdict` line when one exists, otherwise from the **`rules`** line. A PE file prints no `verdict :` line - its real verdict is the `malicious / benign:` reason - so for PE files `verdict_level` follows the rule verdict only:

```text
text:  [structure] malicious / benign: LOW SUSPICION (12 / 100, medium confidence, ...)
json:  "verdict_level": "CLEAN", "score": 0
```

For non-PE files (ELF, script, document) a `verdict :` line exists and the JSON matches it. So on a PE, parse `reasons[].text` for the `malicious / benign:` entry, or use `report --json-file` (`.verdict.level` / `.verdict.score`), which is computed directly and is the reliable machine contract.

### `ioc`

```json
{
  "file_type": "...", "size": 2048, "md5": "...", "sha256": "...", "imphash": "...",
  "urls": ["..."], "ips": [], "domains": [], "emails": [], "crypto": [],
  "config": [["url", "http://..."], ["mutex / named object", "Global\\{...}"]],
  "mitre": [["T1055", "Process Injection"]]
}
```

`ioc --stix` emits a STIX 2.1 `bundle` whose `objects` are `indicator` entries, each with `spec_version: "2.1"`, `created`, `modified`, `name`, `description`, `pattern`.

### `hashes`

```json
{
  "md5": "...", "sha256": "...", "imphash": "...",
  "authentihash": {"sha256": "...", "header_bytes": 1024, "sections_hashed": 3,
                   "extra_bytes": 2048, "certificate_table_bytes": 0, "note": "..."},
  "authentihash_skipped": null,
  "sections": [{"name": ".text", "raw_size": 512, "md5": "...", "sha256": "...", "note": ""}]
}
```

### `headers` / `sections` / `imports` / `exports`

```json
{"machine": "x86-64 (AMD64)", "bits": 64, "is_dll": false, "timestamp": 1593835520,
 "timestamp_utc": "2020-07-04 04:05:20 UTC", "num_sections": 3, "entry_rva": 4096,
 "image_base": 5368709120, "subsystem": "Windows Console", "size_of_image": 16384,
 "checksum": 0, "linker_version": "1.0"}
```

`sections` is a bare array of `{name, virtual_address, virtual_size, raw_offset, raw_size, characteristics, flags, entropy, readable, writable}`.

`imports` is `{imports[] {dll,name,ordinal,iat_rva}, delay_imports[], delay_dlls[], import_bindings[] {dll,ilt_rva,iat_rva,time_date_stamp,entries,differing}}`.

### `packed` (the risk model)

```json
{
  "level": "normal", "score": 1, "reasons": ["..."], "opaque": false,
  "threat": {"level": "...", "score": 0, "confidence": "...", "reasons": [], "benign_signals": [],
             "caveats": [], "behaviours": [], "signals": [], "techniques": [], "band_reason": "..."},
  "audit": [{"check": "...", "measurement": "...", "points": 0, "reason": "..."}],
  "not_measured": []
}
```

`opaque: true` is the field to branch on for "static cannot see the payload". `not_measured` lists checks that did not run - not the same as passing.

### `packers`

```json
{"builtin": [], "stub_analysis": [], "key_candidates": [], "decode_preview": [], "die": null}
```

`die: null` means the optional Detect It Easy cross-check is not configured, not that detection failed.

### `apis`, `behavior`, `mitre`

```json
{"hits": [{"category": "anti-debug", "dll": "KERNEL32.dll", "function": "IsDebuggerPresent",
           "why": "checks for a debugger", "common": true}], "call_sites": []}
```

```json
[{"category": "persistence", "name": "run-key persistence", "evidence": "...",
  "explanation": "...", "confidence": "medium"}]
```

```json
{"techniques": [{"technique": "T1622", "name": "Debugger Evasion", "apis": ["IsDebuggerPresent"]}],
 "capability_score": {"score": 13, "level": "moderate", "contributions": []}}
```

### `net`

```json
{"network_imports": [],
 "iocs": {"urls": ["..."], "ips": [], "domains": [], "emails": [], "encodings": []},
 "endpoints": {"endpoints": [...], "regions": [...], "families": [...], "candidates": [...]},
 "packed_verdict": {"level": "...", "score": 1, "reasons": [], "opaque": false, "threat": {}, "audit": [], "not_measured": []}}
```

### `profile`

```json
{"heuristic": true, "packing": null, "structure_read": true, "imports_examined": 4,
 "strings_examined": 14,
 "type_guesses": [{"label": "...", "confidence": "...", "evidence": "..."}],
 "family_guesses": [], "encryption": [], "writes": [], "network": ["..."],
 "persistence": ["..."], "does": []}
```

### `classify`

```json
{"registry_keys": ["..."], "file_paths": ["..."], "mutexes": ["..."], "user_agents": ["..."],
 "http_headers": [], "emails": [], "crypto_addresses": [], "guids": [],
 "base64_blobs": ["..."], "rot13_decoded": [], "decoded_b64": [], "hex_blobs": []}
```

### `strings`, `xstrings`, `carve`, `config-extract`, `rules`, `diedb`

```json
{"strings": [{"offset": 1024, "encoding": "ascii", "text": "http://..."}], "stack_strings": []}
```

```json
{"verdict": "clean", "weight": 0, "matches": []}
```

```json
{"results": [{"kind": "tool", "name": "simple patch", "version": "", "options": "", "script": "PE/tool_simple_patch.6.sg", "evidence": "..."}],
 "scripts_total": 1132, "scripts_ran": 1098, "scripts_failed": 34,
 "unsupported_natives": ["PE.getCompilerVersion", "..."], "errors": [],
 "entry": {"ep_offset": 512, "ep_rva": 4096, "ep_va": 5368713216, "ep_section": ".text",
           "overlay_offset": null, "overlay_size": 0}}
```

`carve` and `config-extract` return bare arrays of hits (`config-extract`: `{kind, value, offset, encoding, note}`). `xstrings` returns an array of decoded strings with their key.

### `emulate` and `decode`

```json
{"packer_shapes": [], "watch_hits": [], "watch_reads": [], "mz_hits": [], "mz_scan": [],
 "reg_watch": [], "prov_chain": [], "prov_origin": null, "prov_truncated": false,
 "prov_dropped": 0, "prov_end": "...", "probe_hits": []}
```

The full emulator report carries many more fields when a run does something; the ones above are always present.

```json
{"region": "...", "layers": [{"method": "aes-128-ctr", "key": "...", "in": 2288, "out": 2288, "confidence": 120}],
 "artifact": {"kind": "PE image", "size": 2288, "indicators": [], "strings": []},
 "gave_up": null}
```

### `archive`

```json
{"container": "ZIP", "entries_scanned": 1, "entries_triaged": 1, "entries_total": 1,
 "truncated": false, "findings": [],
 "entries": [{"path": "a.exe", "size": 2048, "true_type": "Windows PE executable (x86-64 (AMD64))",
              "verdict": "CLEAN-LOOKING (clean (0/100))", "flags": [], "children": null}],
 "worst": "CLEAN-LOOKING"}
```

### `rules` with `--yara` and `capa`

`rules` keeps the same shape whichever engine ran; `rules --json` returns `{verdict, weight, matches}`. `capa` is text only.

## Files written by Don

### `report --json-file out.json`

Top-level keys, in order:

```text
tool, file, md5, sha256, imphash, machine, bits, verdict, threat, capability, sections,
compiler, packers, signature, static_config, dotnet, embedded_payloads, rules, note,
profile, ransomware_variant, detect_it_easy
```

`verdict` is `{level, score, reasons, audit, not_measured}`; `threat` is `{level, score, confidence, behaviours, reasons, benign_offsets, caveats, techniques}`; `signature` is `{signed, algorithm, embedded_digest, computed_digest, digest_matches, certs, timestamp_countersignature, flags}`; `rules` is `{engine, origin, rules, rule_files, compile_errors, failed, matches}`. `dotnet` is `null` on a native PE. This object is the one to store: it is compact, stable across the human-facing formats, and enough to reconstruct a report.

### `case --out DIR`

```text
ioc.json     indicators in the ioc shape
stix.json    STIX 2.1 bundle
rule.yar     draft YARA rule
report.html  self-contained HTML report
SUMMARY.txt  the one-page human summary
```

`--single FILE` writes only the HTML. `--unpack` adds what the interpreter recovered.

### `batch`

One JSON object per analysed file on stdout, one per line (JSON lines), then a summary line on stdout after the objects:

```json
{"file": "samples/demo.exe", "status": "", "signed": false, "digest_matches": null, "payloads": 0,
 "md5": "...", "sha256": "...", "verdict": "normal", "verdict_score": 1, "capability_score": 13,
 "toolchain": "unknown", "packers": [], "packer_hits": [], "imports": 4, "urls": 1, "ips": 0, "domains": 0}
```

Parse line by line and skip lines that do not start with `{`. `--baseline` reads earlier output and adds the new/changed/unchanged marking.

### Folder `triage --csv`

```text
file,type,verdict,score,sha256
demo.exe,Windows PE (x86-64 (AMD64)),CLEAN,0,7717d002...
```

The verdict column uses the sweep vocabulary (`CLEAN`, and the higher bands), which is **not** the single-file vocabulary. See `analysis-recipes.md` recipe 1.

### `ioc --stix`, `yara`, `yara-export`

`--stix` writes a STIX bundle to stdout. `yara` prints a YARA rule as text with a header saying it was generated from strings and must be reviewed. `yara-export` prints `{"rule": "..."}` under `--json`, and the rule text otherwise.

## Parsing recipes

Branch on the verdict without a JSON parser in the way:

```sh
don suspect.exe triage --json | jq -r '.verdict_level, .score'
```

```sh
don suspect.exe triage --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["verdict_level"], d["score"]); [print("-", r["text"]) for r in d["reasons"]]'
```

Fail a build when a file is suspicious:

```sh
don app.exe triage --json > t.json
python3 - <<'PY'
import json, sys
d = json.load(open("t.json"))
sys.exit(1 if d.get("score", 0) >= 40 else 0)
PY
```

Collect every endpoint from a sample:

```sh
don suspect.exe net --json | jq -r '.iocs | (.urls[]?, .ips[]?, .domains[]?)'
```

Keep a case record that survives a rebuild:

```sh
don suspect.exe report --json-file "case/$(sha256sum suspect.exe | cut -c1-16).json"
```

## Things that will bite a parser

- Text-under-`--json` commands (list above) - check the command, not just the flag.
- `Error:` lines go to **stderr** with exit 1; stdout stays empty. Do not read empty stdout as "no findings".
- `triage` on a folder prints a table, but with `--json` it returns `{files[], executed, total, shown, min_score}`, where each file entry is the same triage object plus `file` and `type`. Use `--csv` when you want a flat file.
- `report --json-file` writes a file; it prints only `wrote ...` lines to stdout.
- `batch` mixes JSON lines with a human summary line at the end.
- Numbers in `fields` are pre-formatted strings (`"size": "2048 bytes"`); use `ioc`/`hashes` when you need raw integers.
