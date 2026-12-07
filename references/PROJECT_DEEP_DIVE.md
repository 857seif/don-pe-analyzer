# 01 // PROJECT DEEP DIVE

> **Purpose:** Give the agent a repeatable method to understand the entire DON codebase, rather than relying on README summaries.

## 1. Authority hierarchy

| Priority | Source | Why |
|---:|---|---|
| 1 | Active binary and current source | Defines what actually works now |
| 2 | `Cargo.toml`, `Cargo.lock`, toolchain files | Defines package, features, dependencies, MSRV |
| 3 | CI workflows and release assets | Shows supported targets and build process |
| 4 | README and docs | User-facing intended behavior |
| 5 | Changelog and release notes | Explains changes over time |
| 6 | This skill | Workflow guidance, not a substitute for verification |

## 2. Repository identity

- **Project:** DON — Dissect On Neutralized
- **Repository:** `857seif/don-pe-analyzer`
- **Primary language:** Rust
- **Frontends:** CLI and native GUI (verify active targets/features)
- **GUI technology observed in project snapshots:** egui/eframe
- **CLI technology observed in project snapshots:** clap
- **Core design:** shared analysis functionality for frontends

Always re-check version, license, edition, minimum Rust version, and binary targets from the current manifest.

## 3. Repository reconnaissance

### First-pass commands

```sh
git status --short --branch
git log -8 --oneline --decorate
git ls-files
```

Search likely documentation and build files:

```sh
find . -maxdepth 4 -type f
```

PowerShell:

```powershell
Get-ChildItem -Force
Get-ChildItem -Recurse -File -Depth 4
```

### High-value files and folders

| Path | Questions to answer |
|---|---|
| `README.md` | What does the project promise to users? |
| `CHANGELOG.md` | What changed between versions? |
| `Cargo.toml` | Package, features, binaries, dependencies, MSRV? |
| `Cargo.lock` | Exact resolved dependency versions? |
| `rust-toolchain*` | Pinned toolchain? |
| `.github/workflows/` | Which OS/targets are built and tested? |
| `src/` | Where are entry points, commands, parsers, UI, engine? |
| `tests/` | What behavior is covered? |
| `rules/` | Which rules ship and how are they loaded? |
| `docs/` | What design/usage docs exist? |
| `samples/`, `examples/` | What fixtures exist and are they safe? |
| `benches/` | What performance behavior is measured? |
| `tools/` | What helper tooling exists? |

Do not assume a path exists because an earlier release had it.

## 4. Architecture tracing checklist

Trace each layer using exact module, type, and function names from the current checkout.

1. **Binary entry points** — CLI and GUI `main` functions.
2. **Argument model** — clap structs/enums, global options, command hierarchy.
3. **Dispatch** — command-to-handler mapping.
4. **Shared engine** — analysis context and result types.
5. **Format detection** — magic/signature and parser selection.
6. **Format parsers** — PE and each supported non-PE format.
7. **Analysis passes** — structure, strings, heuristics, rules, code.
8. **Emulation** — instruction interpreter and simulated API/resource behavior.
9. **Rules** — loading, matching, severity, evidence references.
10. **Reporting** — JSON/HTML/Markdown/STIX/YARA serializers.
11. **GUI** — app state, navigation, views, background work.
12. **Integrations** — network clients, hash lookup, remote analysis.
13. **Tests** — unit, integration, fixtures, regression coverage.

## 5. Architecture diagram template

Replace placeholders with verified source names:

```text
                 ┌──────────────────────┐
                 │      User Input      │
                 └──────────┬───────────┘
                            │
               ┌────────────┴────────────┐
               │                         │
        ┌──────▼──────┐           ┌──────▼──────┐
        │     CLI     │           │     GUI     │
        │  clap args  │           │   egui UI   │
        └──────┬──────┘           └──────┬──────┘
               │                         │
               └────────────┬────────────┘
                            │
                   ┌────────▼────────┐
                   │ Shared Analysis │
                   │     Engine      │
                   └────────┬────────┘
                            │
          ┌─────────────────┼──────────────────┐
          │                 │                  │
   ┌──────▼──────┐  ┌───────▼──────┐   ┌───────▼──────┐
   │ Format/Parse│  │ Analysis Pass│   │ Rules/Reports│
   └─────────────┘  └──────────────┘   └──────────────┘
```

This is a conceptual map only. Confirm actual data flow before presenting it as implementation architecture.

## 6. Feature coverage matrix

Populate this matrix from source and tests. Never leave a guessed capability marked as supported.

| Format | Identify | Metadata | Strings | Code | Rules | Reports | Extract |
|---|---|---|---|---|---|---|---|
| PE | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| ZIP | Verify | Verify | Verify | N/A / verify | Verify | Verify | Verify |
| Electron ASAR | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| Java class/JAR | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| .NET | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| Python/PyInstaller | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| ELF | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| Android APK | Verify | Verify | Verify | Verify | Verify | Verify | Verify |
| Office | Verify | Verify | Verify | N/A / verify | Verify | Verify | Verify |
| Installer | Verify | Verify | Verify | N/A / verify | Verify | Verify | Verify |

## 7. Release intelligence

Inspect:
- Latest stable release and prerelease state.
- Tag and associated commit.
- Asset names and target triples.
- CI build matrix and artifact naming.
- Checksums/signatures, if published.
- Feature flags and GUI availability.
- Release notes and breaking changes.

Output a release decision record:

| Field | Value |
|---|---|
| Selected version | Exact tag/version |
| Commit | Exact SHA if available |
| OS / architecture | Detected target |
| Asset | Exact filename |
| Source | Official release URL |
| Checksum | Verified / unavailable |
| GUI support | Verified / not verified |
| Rollback | Exact preserved version/path |

## 8. Dependency review

Read exact current dependencies and feature flags from `Cargo.toml`. Historical versions have used crates for binary parsing, instruction decoding, CLI parsing, GUI, serialization, compression, cryptography, and YARA-related work. This list is not exhaustive or guaranteed current.

## 9. What a good codebase briefing contains

- Verified repository commit and version.
- Entry points and command dispatch.
- Module map with source paths.
- Analysis pipeline and shared data structures.
- Format support matrix.
- Rule and report architecture.
- Network and external side effects.
- Test coverage and known gaps.
- Build targets and platform constraints.
- Unresolved questions clearly marked.
