# 04 // STATIC ANALYSIS HANDBOOK

## 1. Evidence language

| Term | Meaning |
|---|---|
| **Observed** | Directly present in parser output or file structure |
| **Indicated** | Suggested by a heuristic, rule, or pattern |
| **Inferred** | Analyst interpretation supported by multiple observations |
| **Unknown** | Not established by available evidence |
| **Not observed** | Not found in performed checks; absence is not proven |

## 2. Triage discipline

A verdict/score is a tool result, not a universal truth. Do not call a score a probability unless the project explicitly defines it as one.

Always include:
- file name and SHA-256;
- format and architecture;
- DON version/commit;
- exact command(s);
- verdict and score as reported;
- top evidence;
- confidence and limitations.

## 3. Hashes and identity

Hashes identify byte content. If one byte changes, the cryptographic hash should change. Reputation services may have incomplete, stale, or conflicting data. A hash match does not prove the current file is safe.

## 4. PE structure

### DOS and PE headers
Inspect DOS header, PE signature, COFF machine, section count, timestamp, characteristics, optional-header magic, image base, entry point, alignments, image/header sizes, subsystem, DLL characteristics, and data directories.

A strange timestamp is not proof of maliciousness. Build systems can zero, forge, or normalize timestamps.

### Sections
Review names, RVAs, virtual/raw sizes, offsets, permissions, alignment, overlaps, and entry-point placement. RWX permissions or unusual names can be suspicious but may have legitimate explanations.

### Imports
Imports show available API references, not proof that a function is called. Consider dynamic resolution, unused imports, compiler/runtime dependencies, and call-site evidence.

### Exports
Document exported names, ordinals, and forwarders. Do not infer malicious intent from the export surface alone.

### Resources
Review icons, manifests, version data, embedded objects, resource types, languages, and sizes. Ask before extracting files to disk.

### TLS
TLS callback metadata may indicate loader-time initialization. Report parsed addresses and references. Do not provide guidance for weaponizing callbacks or concealing execution.

### Relocations
Explain base relocation purpose and report malformed or unusual entries with their offsets/types.

### Certificates
Separate certificate-table presence, digest verification, signer identity, timestamp, revocation, and trust-chain validation. A signed file is not guaranteed safe; an unsigned file is not automatically malicious.

### Debug/PDB
PDB paths can reveal build-environment metadata. Treat them as metadata, not proof of intent.

### Overlay
Data appended beyond the mapped image can be benign or suspicious. Identify contents before interpreting.

## 5. Entropy and packing

- Entropy ranges from 0 to 8 bits per byte.
- High entropy is compatible with compression, encryption, or packing.
- Compressed resources, images, and ordinary data can also have high entropy.
- Packer labels are heuristic.
- If the bytes remain opaque, say that static analysis did not resolve them. Do not invent payload contents.

## 6. Strings and network indicators

Strings may be dead data, debug messages, decoys, library text, or configuration. Check references and context.

Defang indicators in prose:
- `https://example.invalid` → `hxxps://example[.]invalid`
- `example.com` → `example[.]com`

Never click, resolve, ping, browse, or connect to extracted indicators automatically.

## 7. Code and control flow

- Disassembly is instruction decoding, not source recovery.
- Function discovery can be incomplete.
- Indirect branches and obfuscation can break CFG/callgraph recovery.
- Pseudo-source is approximate.
- Emulator output is a simulation inside DON, not native host execution.
- Explicitly state unsupported instructions/APIs when known.

## 8. Rules and ATT&CK

For each match, capture rule ID, title, severity, evidence, and rule origin. Generated YARA is a draft until tested against benign samples. ATT&CK mappings describe a technique category; they do not prove successful execution.

## 9. Multi-format analysis

For ZIP, ASAR, Java, .NET, Python, ELF, APK, Office, scripts, and installers:

1. Verify current parser support.
2. Determine analysis depth for that format.
3. Identify nested objects and hashes.
4. State unsupported features.
5. Do not run macros, scripts, installers, bytecode, or embedded executables.

PE is expected to be the deepest path; never imply equivalent coverage for every format.

## 10. Correlation matrix

| Signal | What it may mean | What it does not prove |
|---|---|---|
| High entropy | Compressed/encrypted/packed region | Malware |
| Suspicious import | Capability reference | API was called |
| Unsigned | No recognized signature | Maliciousness |
| Signed | Signature metadata exists | Safety or trusted chain |
| Network string | Embedded indicator/config | Connection occurred |
| Rule match | Pattern matched | Full behavior or family identity |
| MITRE mapping | Behavior category | Technique succeeded |
| Emulator trace | Simulated path observed | Real host execution |

## 11. Recommended report sections

1. Executive summary.
2. Scope and method.
3. Sample metadata.
4. Verdict and confidence.
5. Structural findings.
6. Imports/capabilities.
7. Strings and network indicators.
8. Rules and ATT&CK context.
9. Code/emulation findings.
10. IOCs.
11. Limitations and false-positive considerations.
12. Defensive recommendations.
13. Appendix with exact DON version and commands.
