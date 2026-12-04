# Landing page copy (v1)

Copy for the project page. Short lines are meant to be used as they are; the
notes in brackets say where each block goes. No claim here goes beyond what the
README states.

## Hero

[headline]
**Read what is inside a file without ever running it.**

[subhead]
Don is a static analyzer for Windows programs, scripts, archives, documents and
Linux binaries. It tells you what a file is, how it was built, what it could do,
and why it reached its verdict. Native desktop app and a command line, both
driven by the same engine.

[primary button] Download
[secondary button] Read the manual

[one line under the buttons]
Windows · two binaries in one folder · nothing is ever executed

## Three lines that carry the product

- **Static by construction.** Don parses bytes. It never starts the program,
  loads it as a library, or opens a document in its application.
- **Every verdict is explainable.** Scores come from named rules and named
  findings, and the reasons sit next to the result. A false alarm can be judged
  by a person.
- **Capability is not proof.** "Contains a debugger check" means the file holds
  the means to do something, not that it did it. Don says so in its own output.

## What it reads

| Group | Formats |
|---|---|
| Windows | PE executables, DLLs, drivers, .NET assemblies, installers |
| Scripts | PowerShell, JavaScript, VBScript, batch, and layered obfuscation |
| Packages | Java JAR and class files, Python bytecode, Electron asar, browser extensions |
| Documents | Office with macros, RTF, equation objects |
| Archives | ZIP, with every entry scanned in memory |
| Linux and mobile | ELF binaries, Android APKs |

The type comes from the content, not the extension, and Don says so when the two
disagree.

## What you get on screen

- A verdict with a score and the reasons behind it.
- Header, sections, imports, exports, resources, certificates, relocations.
- Functions, disassembly, approximate pseudo C, API capability groups, crypto
  constants, cross-references.
- Strings with noise filtering, network indicators, embedded payload carving,
  search and file diffing.
- Named packer detection, static UPX unpacking, and an interpreter that follows a
  custom stub to the point where it generates and runs its own code, inside the
  emulator and nowhere else.
- 13 Views: the same analysis asked 13 different questions.
- Case export: indicators as JSON or STIX, a starter YARA rule, a written summary.

## Command line

`don FILE triage` answers "what is this and should I worry" in one screen. More than seventy
subcommands cover headers, sections, imports, strings, entropy, carving,
YARA generation, similarity, timelines, and the optional integrations. Same
engine, same numbers as the window.

## Safety, stated plainly

| Topic | What Don does | What it never does |
|---|---|---|
| Opening a file | Reads and parses the bytes | Run it, or call into it |
| Unpacking | Decodes open formats itself and writes a new file next to the original | Run the unpacked file; it is only re-parsed and reported as structurally valid |
| Emulation | Interprets instructions inside Don against fake files, registry and network | Start the program as a real process |
| VirusTotal | Sends the SHA-256 hash for a lookup | Upload the file unless you press the separate upload button |
| CAPE server | Uploads only to your own server, only after you confirm | Upload anywhere else |
| API keys | Keeps keys you type in a local config file | Print a saved key back in full |

## FAQ

**Does it run the file?**
No. Nothing in Don executes a sample. The unpacker decodes bytes, the emulator
interprets instructions in a simulated environment, and the result is a new file
that is parsed again, never started.

**Is this a Tauri or Electron app?**
No. The window is a native application built with egui, and the command line is
the same Rust binary family. There is no web view.

**Will it tell me a file is safe?**
It will not. A clean result means no known bad pattern was found. Don gives you
evidence and a score, not a guarantee.

**Does anything leave my machine?**
Only features you configure and confirm: a VirusTotal hash lookup, your own CAPE
server, or an optional AI summary provider. Each one says so on screen.

**What does "recovered" mean for a custom packer?**
Don interprets the stub's instructions in its own emulator until the stub
produces its own code and runs it there. At that moment Don dumps the image,
rebuilds the import table and writes the payload next to the original. It reports
the result as structurally valid because the headers parse. It does not promise
the payload is complete, and nothing is ever run outside the emulator.

## Footer line

Static analysis only. The file is never executed.
