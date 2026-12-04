# Rules

Drop `.yar` / `.yara` files in this folder (subfolders are searched too) and run:

    don FILE rules --dir rules

Every file is compiled as its own namespace, so a match says which file it came from.
`meta: severity = "high"` and `meta: description = "..."` are read and shown; a rule
with neither is listed as `info`.

This is the real YARA language (yara-x, BSD-3-Clause), so rules written for YARA run
as written, including the `pe`, `hash`, `math` and `dotnet` modules. Rule files that
fail to compile are reported and skipped; the rest still run.

`don FILE rules` without `--dir` uses the bundled set through the built-in subset
matcher. Add `--yara` to run that same bundled set through yara-x instead.
