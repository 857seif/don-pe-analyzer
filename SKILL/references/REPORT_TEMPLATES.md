# 07 // REPORT & DOCUMENTATION TEMPLATES

## 1. Quick triage

```md
# DON TRIAGE REPORT

| Field | Value |
|---|---|
| File | |
| SHA-256 | |
| Format / architecture | |
| DON version / commit | |
| Command | |
| Verdict / score | |
| Confidence | |

## Executive summary

## Observed evidence

## Interpretation

## Alternative explanations

## Limitations

## Recommended next static checks
```

## 2. Full static-analysis report

```md
# STATIC ANALYSIS REPORT

## 01 — Executive Summary
## 02 — Scope and Method
## 03 — Sample Metadata
## 04 — Verdict and Confidence
## 05 — File Structure
## 06 — Sections and Entropy
## 07 — Imports, Exports, and Capabilities
## 08 — Resources and Embedded Content
## 09 — Strings and Network Indicators
## 10 — Rules and ATT&CK Context
## 11 — Code and Control Flow
## 12 — Emulation Findings
## 13 — IOCs
## 14 — Limitations and False Positives
## 15 — Defensive Recommendations
## 16 — Appendix: Exact Commands and DON Version
```

## 3. CLI catalog entry

```md
## `don COMMAND`

**Verification:** Binary verified / Source only / Docs only / Historical

### Purpose
### Exact syntax
### Positional arguments
### Options and flags
### Defaults
### Supported inputs
### Output format and destination
### Side effects
### Safe example
### Expected output
### Common errors
### Related commands
### Source/help references
```

## 4. Build report

```md
# DON BUILD REPORT

## Environment
- OS/version:
- Architecture:
- Rust/Cargo:
- Git commit:
- Cargo features:

## Commands executed
## Build output
## Tests and checks
## Warnings/errors
## Binary location
## Verification (`--version`, `--help`)
## Rollback path
```

## 5. Evidence table

| ID | Observation | Location / offset | Source command | Confidence | Alternative explanation |
|---|---|---|---|---|---|
| E-01 | | | | | |
| E-02 | | | | | |

## 6. Versioned command manual metadata

Every generated `DON_CLI_REFERENCE.md` must state:
- exact DON version;
- Git tag/commit if available;
- OS and architecture;
- capture date;
- executable path;
- root help captured;
- number of top-level commands;
- number of nested commands;
- commands that could not be inspected;
- whether source handlers were checked.
