# Community YARA rule bundle

Embedded rules were extracted from public community collections and filtered
to the subset of YARA the don engine supports. Only rules whose strings
and conditions parse under our engine are included; all others were skipped.

| Source | License | Files | Rules in repo | Embedded | Skipped (condition) | Skipped (strings) | Skipped (imports) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Neo23x0/signature-base (https://github.com/Neo23x0/signature-base) | DRL 1.1 | 755 | 5761 | 748 | 2111 | 2821 | 81 |
| elastic/protections-artifacts (https://github.com/elastic/protections-artifacts) | Elastic License 2.0 | 1057 | 3070 | 1915 | 60 | 1095 | 0 |
| horsicq/Detect-It-Easy yara_rules (https://github.com/horsicq/Detect-It-Easy) | GPL-2.0 | 3 (packer.yar, crypto_signature.yar, packer_compiler_signatures.yar) | 1820 | 86 (kept in src/data/die-yara-gpl.rules, clearly separated GPL files, full text in LICENSE-GPL-2.0.txt) | 1734 | - | - |
| InQuest/yara-rules (https://github.com/InQuest/yara-rules) | MIT | 38 | 42 | 6 | 36 | 0 | 1 (non-pe imports) |
| tenable/yara-rules (https://github.com/tenable/yara-rules) | BSD-3-Clause | 10 | 11 | 5 | 6 | 0 | 2 (non-pe imports) |
| reversinglabs/reversinglabs-yara-rules (https://github.com/reversinglabs/reversinglabs-yara-rules) | MIT | 310 | 1547 | 0 (all rules use uint*/at/hex-jump features outside the engine subset) | - | - | 1 |
| volexity/threat-intel (https://github.com/volexity/threat-intel) | BSD-2-Clause | 27 | 129 | 94 | 35 | 0 | 3 (non-pe imports) |
| MalGamy/YARA_Rules (https://github.com/MalGamy/YARA_Rules) | DRL 1.1 | 23 | 23 | 1 | 22 | 0 | 0 |
| CybercentreCanada/CCCS-Yara (https://github.com/CybercentreCanada/CCCS-Yara) | MIT | - | - | 0 (validator/spec repo, not a ruleset) | - | - | - |
| Yara-Rules/rules | GPL-2.0 | - | - | 0 (not reviewed; DIE GPL rules included instead per owner decision 2026-11-30) | - | - | - |

Attribution: each embedded rule keeps its original `author` meta field when
present, and every rule is prefixed with a `// source:` comment naming the
upstream repo, file, and license. Full license texts are in this directory:
- signature-base/LICENSE-DRL-1.1.txt
- protections-artifacts/LICENSE-Elastic-2.0.txt
- inquest/LICENSE-MIT.txt
- tenable/LICENSE-BSD-3-Clause.txt
- reversinglabs/LICENSE-MIT.txt
- volexity/LICENSE-BSD-2-Clause.txt
- malgamy/LICENSE-DRL-1.1.txt
- LICENSE-GPL-2.0.txt (Detect-It-Easy yara_rules: packer, crypto, packer/compiler signatures)

Copyleft note: the DIE yara_rules are GPL-2.0, included per the project owner's
explicit decision (2026-11-30). They ship as clearly separated rule data files
(src/data/die-yara-gpl.rules) with their license text; Don's own code is
GPL-2.0-or-later (see LICENSE).

Filtering is lossy by design: xor/base64-modified strings, hex jumps and
alternations, nibble wildcards, regex outside the `.`/`.*`/`\xNN` subset,
for-loops, offsets, file-position operators, uint*/entrypoint/math/hash
conditions, and non-`pe` module imports cause a rule to be skipped.
