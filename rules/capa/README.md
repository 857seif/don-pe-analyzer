# capa rules

Unmodified rule files from Mandiant's capa-rules, release v9.2.1
(https://github.com/mandiant/capa-rules), Apache License 2.0 - see LICENSE.txt.

`nursery/` (experimental rules that capa itself does not ship by default) and
`malware-family/` (two rules, needs the full engine) are left out. The rest is
here as published: 623 rules.

Don reads the same YAML capa reads and evaluates it against facts taken from the
file: imports, strings, immediates, mnemonics, section names, exports. capa's own
engine builds a call graph and evaluates function-, basic-block- and
instruction-scoped features inside it; Don evaluates them against the whole file,
so a rule that asks "this function calls X after Y" is answered as "both are
present in this file". That can match more than capa would. Rules that ask only
about file-level facts are exact. Rules that need a feature Don cannot compute
(dotnet properties, class/namespace names, some characteristics) are reported as
skipped, never as clean misses.
