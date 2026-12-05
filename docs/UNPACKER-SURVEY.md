# Unpacker / deobfuscator survey for Don (static, no native execution)

Date: 2026-12-04. Test input: aegis-1.0 plain / vmprotect / themida-free (from the zip). Nothing was run natively. Emulator-only tools were allowed and are marked. Rows for the table are in don-unpacker-survey-rows.csv (one line per project, add rows at the bottom).

Stars were read from the GitHub API before it rate-limited me. "not fetched" means I did not get the number. Star counts are not a maturity signal here: several repos with hundreds of stars are 1 to 2 months old.

## 1. Plain statements first

1. VMProtect packer layer: three independent static tools run on the aegis VMProtect sample and recovered the same thing, byte for byte in all section data. This is the one integration candidate with real evidence.
2. The aegis "themida-free" file is NOT packed by Themida. There is no real Themida-packed sample in the corpus.
3. No open-source tool I found devirtualizes VMProtect or Themida in a way that can run inside a never-execute Rust analyser today. The static devirtualizer (NoVmp) is GPL-3, C++/VTIL, covers VMP 3.0 to 3.5 only, last commit 2021, and did not build here. The newer ones (3.7+) all need emulation traces.
4. Themida: no usable open-source static unpacker exists. The one emulator-based candidate (x86rc/unthemidator) needs real Windows system DLLs and failed here.

## 2. Ranked table (what can be reimplemented in a Rust static analyser)

| # | Family | Project | Licence | Lang | Method | Linux | Tested here | Verdict for Don |
|---|---|---|---|---|---|---|---|---|
| 1 | VMProtect packer layer | YuroGod/VMPStaticUnpacker | none | Python | static | yes | works | Reimplement. Also adds claimed VMP 3.9.5 layout (unverified) |
| 1 | VMProtect packer layer | oureveryday/VMPUnpacker | none | C++/Py | static | yes | works, identical to #3 | Reimplement (same technique) |
| 1 | VMProtect packer layer | notsnakesilent/VMPStatic | MIT | Go | static | yes | works | Reimplement; MIT so code can be ported with notice |
| 2 | .NET (ConfuserEx, BitMono, JIEJIE, Obfuscar, NET Reactor) | ATRAPSLLC/dotscope | Apache-2.0 | Rust | static + CIL emulator | yes | not run (no .NET sample) | Best .NET option: already Rust, usable as a crate |
| 3 | multi | orcastor/unpack | MIT | Rust | static | yes | detect returned null on all 3 files | Licence-clean Rust skeleton only; detection is name-based, VMP/Themida detect-only or shallow |
| 4 | UPX, MPRESS, ASPack, FSG, Petite, NsPack, PECompact, MEW, kkrunchy | horsicq/XVolkolak | MIT | C++/Qt | own x86 emulator to OEP | Qt needed | not built | Best reference design for emulator-to-OEP unpackers across 21 families |
| 4 | UPX, MPRESS | avast/retdec unpackertool | MIT | C++ | static | yes | not run | Port algorithms |
| 4 | ASPack | zed-0xff/pedump aspack.rb | MIT | Ruby | static | yes | not run | Port algorithm |
| 4 | ASPack FSG MEW MPRESS PEtite UPX | unipacker/unipacker | GPL | Python/Unicorn | emulation | yes | not run | Study only (GPL) |
| 5 | all (detection) | horsicq/Detect-It-Easy | MIT | C++/JS sigs | signatures | yes | not run | Port signature data for packer identification |
| 6 | VMP, Themida (docs) | guoxing2024/magicmida-rs | GPL-3 | Rust | dynamic + static /analyze | no | build failed | Read its detection notes; code not integrable |
| 7 | Themida / CV | x86rc/unthemidator | none | C++/Unicorn | emulation | after patching includes | failed (needs Windows DLLs) | Ideas only, clean room |
| 8 | VMP devirt | can1357/NoVmp | GPL-3 | C++/VTIL | static | no (GCC 11 fails) | build failed | Study only |
| 8 | VMP 3.8 to 3.10 | sexyiam/VMPLift | MIT | C++ | Unicorn trace | untested | no | Young; trace-bound |
| 8 | VMP | rasetsuu/vmp-devirt | MIT text (GitHub: NOASSERTION) | Rust | trace + Unicorn + Remill | untested | no | Young; trace-bound; only Rust devirt |
| 9 | VMP import/OEP | x86rc/vmp-lazy-unpack | none | Python/Unicorn | emulation | yes | failed | Idea only |
| 10 | Themida / VMP | Magicmida, unlicense, vmpdump, Demida, Unmida, nelj14/* | various | various | dynamic/debugger | Windows | not run | Excluded: need native execution |

Excluded for licence: 1-3-7/disrobe is a proprietary "source-available" licence that restricts company use. Not reusable. Not evaluated further.
Not inspected: sudha2323/vmprotectunpacker, Jakiboy/ReVens, binref/refinery (BSD-3, Python, broad static extraction, worth a later look).

## 3. Real runs (exact commands and output)

### 3.1 Sample layout (pefile)
- plain: .text .rdata .data .pdata .fptable .reloc, EP 0x2080
- themida-free: plain's sections + _RDATA + .vlizer (VA 0x29000, raw 0xC7C08, entropy 7.22, flags 0xE0000060), EP 0x20C0. .text entropy 6.57, same size as plain.
- vmprotect: .text .rdata .data .pdata .fptable .vmp00 all with SizeOfRawData 0 (so absent from the file), .vmp01 (tiny), .vmp02 (0x576400 raw, entropy 7.91), EP 0x69036C inside .vmp02.

### 3.2 YuroGod/VMPStaticUnpacker (static)
Needed a one-line `from __future__ import annotations` prepended (script uses a forward reference that fails on Python 3.10). I ran a patched copy, the repo was not changed.
```
$ python3 /tmp/yuro_fut.py aegis-1.0-vmprotect.exe vmprotect-unp.exe
Format: legacy plaintext PACKER_INFO; properties RVA=0x70de7d, lc=3, lp=0, pb=2, dict=0x1000000
Block 01 .text:    src=0x659df1 dst=0x1000   compressed=0xb6d2   uncompressed=0x15800
Block 02 .rdata:   src=0x665c7d dst=0x17000  compressed=0x49eb   uncompressed=0xb000
Block 03 .data:    src=0x67db56 dst=0x22000  compressed=0x196    uncompressed=0xc00
Block 04 .pdata:   src=0x768a32 dst=0x24000  compressed=0x135d   uncompressed=0x1400
Block 05 .fptable: src=0x67192c dst=0x26000  compressed=0xe      uncompressed=0x200
Block 06 .vmp00:   src=0x36b700 dst=0x27000  compressed=0x2b5796 uncompressed=0x335c00
Wrote vmprotect-unp.exe (0x8d5000 bytes)
$ python3 /tmp/yuro_fut.py aegis-1.0-themida-free.exe x.exe
error: no packed PE sections were identified
```
### 3.3 notsnakesilent/VMPStatic (Go 1.23 build, `go build`)
```
$ vmpstatic aegis-1.0-vmprotect.exe vs-vmprotect.exe
VMProtect v2.XX-3.XX [Packed]
PACKER_INFO at file offset 0x398031: 6 plaintext {Src,Dst} entries, LZMA props 5D00000001
... same six blocks ...  Unpacked image size: 9261056 bytes
$ vmpstatic aegis-1.0-themida-free.exe ...
Warning: VMProtect signature not found. The file may still be packed
No virtual-only sections found; no LZMA blocks to decompress.
```
### 3.4 oureveryday/VMPUnpacker (Python version)
```
$ python3 python/vmpunpacker.py aegis-1.0-vmprotect.exe oy-vmprotect.exe
Block 1: Decompressed. Output size=88064 ... Block 6: ... 3365888
Unpacking function completed. Unpacked size: 9261056 bytes
```
Comparison: oureveryday output is byte-identical to VMPStatic's. YuroGod differs in 15 bytes, all in the section table (0x198 to 0x2B1); all section data identical. I did not decode what those header bytes are. The C++ version was not built (the Python version does the same job).

### 3.5 What the recovered image contains
- .text: 88,064 bytes, entropy 6.52 (it was 0 bytes in the file). First function bytes `48 8d 05 41 2c 02 00 c3` are identical to the plain build's.
- .rdata: 53% byte-identical to plain; 104 of 208 long ASCII strings from plain are present verbatim. The rest differ. I did not establish why (string encryption is plausible, unverified).
- .pdata: stays high entropy (7.85). VMProtect scrambles the exception table; magicmida-rs documents the same ("scrambled .pdata").
- Imports: 4 descriptors with 1, 1, 1 and 11 entries, versus 78 KERNEL32 imports in plain. These are VMP's own stubs.
- EP still 0x69036C, in the VMP runtime section. Original entry point not recovered.
- Virtualised functions remain bytecode in .vmp00 (3.3 MB, entropy 7.74). I saw a jmp from .text into .vmp00 at 0x1261; my linear disassembly stopped early so I did not count how many.

### 3.6 x86rc/vmp-lazy-unpack (Unicorn emulation, Linux, `pip install -e .`)
```
$ python3 -m unpack aegis-1.0-vmprotect.exe
unpack failed unknown import
```
Diagnostics (`--diagnostics`, summary.json): stop_reason unknown_import after 220160 blocks at ntdll!ZwQueryVirtualMemory, information_class 2 (MemoryMappedFilenameInformation), not implemented. The emulation got through the unpacker stage and failed in import resolution. No output file.

### 3.7 x86rc/unthemidator (Unicorn, C++20)
Needed `-include cstring -include limits -include climits ...` in CXXFLAGS and cmake 4 (from pip) to build with GCC 11. Built OK.
```
$ ./unthemidator --out-file x.exe aegis-1.0-themida-free.exe
[pe] entry point: 0x1400020c0   [pe] binary type: AMD64
[emulator] failed to setup emulator: failed to load ntdll.dll
```
With ntdll.dll (from vmp-lazy-unpack's catalog) copied to ./modules:
```
[emulator] failed to setup emulator: failed to find export to hook
```
It wants a full set of real Windows system DLLs in ./modules. I do not have those, so it never reached the sample. Same failure on all three aegis files. Expected anyway: the themida-free file has nothing for it to unpack.

### 3.8 orcastor/unpack (Rust, `cargo build --release`, 38 s)
```
$ unpack detect --json aegis-1.0-vmprotect.exe   -> null
$ unpack detect --json aegis-1.0-themida-free.exe -> null
$ unpack detect --json aegis-1.0-plain.exe        -> null
$ unpack unpack -o o.exe --recover aegis-1.0-vmprotect.exe  -> "Saved: o.exe", cmp: identical to input
```
Its VMProtect rule matches only section names `.vmp0 .vmp1 .vmp2 .vmp` exactly, and the aegis sections are `.vmp00 .vmp01 .vmp02`. A real-world miss.

### 3.9 Failed builds
- magicmida-rs (`cargo build --release -p` cli): 34 errors, e.g. `no method named creation_flags found for &mut Command`. Windows-only.
- NoVmp: VTIL, capstone, keystone built; the NoVmp target failed with `static assertion failed: Invalid enum bitfield` in linux-pe headers on GCC 11. Needs clang, which is not installed here. Not run.

## 4. The VMProtect static unpack: how it works, how far it generalises, Rust effort

What it keys on (read from the three sources):
1. Packed sections: virtual size > 0, SizeOfRawData = 0, PointerToRawData = 0, not BSS. In aegis: .text .rdata .data .pdata .fptable .vmp00.
2. A packer table: array of `{source_rva, destination_rva}` pairs. First field of the table is the RVA of a 5-byte LZMA properties blob (`5D 00 00 00 01` = lc3 lp0 pb2, 16 MB dict) and a size (5). YuroGod finds it by searching for those properties and the RVA that points at them. oureveryday finds it by searching for the sequence of destination RVAs (the virtual section RVAs). VMPStatic searches for the `PACKER_INFO` with the same properties.
3. Each block is a raw LZMA1 stream with an end marker, written to its destination RVA. Streams are packed back to back; sizes are not stored (YuroGod uses the destination section size as a cap and requires the end marker).
4. Output is a memory-layout image (raw offset = RVA).

Generalisation, honestly:
- Verified: one sample, the legacy "plaintext destination" layout. All three tools agree.
- Claimed but not verified: YuroGod's second layout for VMProtect 3.9.5 PE32+: destination RVAs XORed with a key that starts as `encoded_dst[0] XOR first_packed_section_rva` and rotates left 7 bits per entry. No 3.9.5 sample here to confirm.
- Does not apply: files without packing (VMP "MinProtection", where the code is already in the file) and variants where the original sections are not in the file and captured only from a live process (magicmida-rs "Packed" mode, runtime section named `.rdata2`). Section-name checks miss these; the criterion is "which sections lost their body".
- Not recovered by any of them: imports, OEP, devirtualisation, .pdata.

Rust effort (my estimate, not measured): about 300 to 500 lines. PE section parse (goblin or pelite or by hand), memchr search for the properties and RVA tables, a raw LZMA1 decoder with explicit props, then map blocks into an in-memory image Don can analyse. A pure-Rust LZMA crate (`lzma-rust2`, used by orcastor) is the candidate; I did NOT check that it decodes raw LZMA1 with end marker and explicit properties. `xz2` (liblzma binding) can do raw filters if a C dependency is fine. Licence: write it from the format description. YuroGod and oureveryday have no licence file, so copying their code is not allowed; VMPStatic is MIT.

Test plan for Don: the three aegis outputs are an oracle (compare section hashes against the files saved from this run); add a negative test with themida-free (must report "no packed sections", as all three tools do).

### 4.1 What Don says about a VMProtect file, and the three cases

The static path above only applies to a build that packed the original sections into sections with no raw data. Real VMProtect output also comes in a mode where it does not, and Don now says which mode it is looking at instead of asserting one for the family. Three facts decide it, all already in the profile: whether the bytes at the entry point are a jump whose target lands in the protector's section, the entropy of the section the entry sits in, and whether that entropy is low enough to be plain code.

- **Entry replaced, section intact.** vmp-x64-test.vmp.exe: entry `e9 bb 92 00 00`, a jump to RVA 0xa2c0 inside .vmp0, and .text at entropy 3.26. Compared against the unprotected build that ships with it, 1000 of its 1024 .text bytes are identical at the same RVA from +0x18. The protector replaced one function and left the rest of the section alone, so the output says that and points at the section, rather than telling a reader the original code is not there in a form anyone can follow.
- **Section transformed.** Entropy 6.5 or above in the entry section means those bytes are not the original code and are not a readable transformation of it. Nothing in the file decodes that, and the output says so.
- **Cannot tell.** vmp3-x86-test.vmp.exe: entry `e8 a3 02 00 00`, a call rather than a jump, and .text at 5.86. Neither plainly unchanged nor plainly transformed. The output says Don cannot tell from the bytes alone and names what would settle it, which is a comparison against the unprotected build.

What this does not change: the block path still needs a build whose original sections have no raw data, and neither of these has one. Detection, the mode sentence and the refusal are the whole claim for these two files.

### 4.2 Compression mode, checked against three real samples, and the rounding rule

Three VMProtect builds in compression mode were available and all three are managed assemblies: 404,992, 141,312 and 149,504 bytes, two large sections each with a virtual size and no raw data, and a PACKER_INFO table pointing two LZMA blocks at them. Don finds the table in all three and decodes every block. The written images were compared against a second implementation written from the format, a separate PE parse, a separate table search and a separate raw LZMA1 decoder with the properties read from the file: the two agree byte for byte on all three. That is proof of the decompression and the write-out, not of self-consistency.

What it does not prove: the destinations hold managed code and metadata, not native instructions. A pass on these files says nothing about recovering original machine code, and no output may read as if it does. The native compression case is still untested.

The rounding rule, which every consumer of this path has to apply: a block's decoded length is rounded up to a page by the format, while the section it lands in declares a smaller virtual size. On the three samples all six blocks overshoot: 83,968 bytes into a .text that declares 83,900, 98,816 into a section that declares 98,338, and the same shape in the other four. On these three the overshoot is harmless twice over: the slack falls in padding before the next section, and all six tails are zero bytes, so the clip changes no byte of any of the three images. The rule still has to hold, because nothing in the format promises a zero tail: a sample whose tail carries data writes it into the next section, and the clip is what stops it. Section data is copied into the image before the blocks are applied, so a rounded length that reached the next section's virtual address would overwrite that section's first bytes with the previous block's tail. Don clips each block to the smaller of the destination section's virtual size and the gap to the next section, leaves the bytes past the declared end zero, and names every clipped block in the output with its decoded and kept lengths. A clipped block is recoverable information; a silently overwritten neighbour is not.

The same guard exists at the other end of the decode: a block is given the room between its destination and the end of the image, and if it fills that room without reaching the end of its own LZMA stream it is refused and named rather than written truncated. None of the three samples does that; all six streams end well inside their room, and decoding them unbounded gives the same bytes as decoding them to the cap. It is a guard against the sample that does.

## 5. Themida: what a genuine packed sample looks like, and what to build

What the aegis themida-free file is: the original code is still there. About 81% of sampled 8-byte chunks of plain's .text appear in this .text (shifted). The second function begins with `e9 ff f9 0b 00`, a jmp into the high-entropy `.vlizer` section. So some functions were virtualised and replaced by jump stubs, and the rest was left alone. That is a virtualisation-only protection, with no packing and no import hiding (78 KERNEL32 imports intact, strings visible). I cannot name the exact Oreans product or option from the file alone.

Per the tools' own docs (not verified on a sample), a real Themida/WinLicense 3.x packed binary should show: the entry point inside the protector's section, not the original .text; original sections present but with no raw data (zero SizeOfRawData and large virtual size is the heuristic magicmida-rs uses, with caveats that 6 genuine Themida samples and VMP "Packed" also match); a nearly empty import table (Themida resolves imports itself); a large high-entropy section holding the protector and VM. unthemidator claims v3.0 to 3.2.6.0 only.

What he should produce with the Oreans demo (my advice, not tested): protect the plain aegis-1.0 with packing/encryption of the application enabled (not only the virtualisation macros), keep the original unprotected exe next to it, and produce both x64 and x86 builds. Use the same source build so the plain exe is the ground truth for OEP, imports and code.

Also needed to test anything else: no real ASPack, Petite, FSG, PECompact, NsPack, MEW, kkrunchy, MPRESS, UPX, Enigma, Obsidium, Armadillo or .NET-obfuscated samples exist in the corpus. XVolkolak and unipacker ship or reference samples for the older families; I did not pull them.

### 5.1 Why this runs on Don's own emulator, not Unicorn

Every tool above that gets anywhere with Themida uses Unicorn. Don will not, and the reason is what this path actually needs. The two ideas worth taking from them are cheap here: a stub that calls its own decompressor and returns into the payload hands over the entry point exactly, and taking execute rights away from a section so that the first fetch from it is the first unpacked instruction is one comparison per step in a single-step interpreter. Neither needs a second engine. A second engine would mean a second memory model, a second register file and two emulators to keep in sync, and on this path it would buy nothing. Unicorn becomes the right answer only if Don ever interprets VM bytecode, where millions of instructions per sample make its speed the deciding factor. Until then this stays a one-engine project.

## 6. Other families (survey only, nothing run)

| Family | Open-source static/emulator recovery found | Notes |
|---|---|---|
| UPX | upx itself (GPL with exception), retdec upx plugin (MIT), orcastor (calls external upx), speakeasy upx example, XVolkolak | Easy; Rust crates exist (nabla-scanner, exav-unpack appeared in search, not evaluated) |
| MPRESS | retdec mpress plugin (MIT), unipacker, XVolkolak, de4dot (MPRESS .NET) | |
| ASPack | pedump aspack.rb (static LZX, MIT), unipacker, XVolkolak | |
| ASProtect | Hendi48/ASpirin (no licence, Windows dynamic), OllyDbg scripts | Nothing static found |
| Petite | unipacker, XVolkolak | |
| FSG | unipacker, XVolkolak, crackinglandia/fuu fsg plugin (MASM) | |
| PECompact, NsPack, MEW | XVolkolak (emulator), unipacker (MEW), OllyDbg scripts | |
| kkrunchy | XVolkolak, SanseoLab/ejUnpacker; packer source in farbrausch/fr_public | Decoder reference is the source |
| Armadillo, Obsidium, Enigma | only debugger scripts or closed tools found | Nothing integrable |
| .NET: ConfuserEx, NET Reactor, Eazfuscator, Dotfuscator, SmartAssembly, Agile.NET, Babel, MPRESS-.NET | de4dot (GPL-3, C#, last commit 2020-08-29, covers all of these per its docs); NETReactorSlayer (GPL-3, 2023-09); AgileDotNetSlayer (GPL-3, 2022-12); EazFixer (MIT, 2026-01-13); wwh1004/ConfuserExTools (MIT, 2021); dotscope (Apache-2.0, Rust: ConfuserEx, BitMono, JIEJIE.NET, Obfuscar, NET Reactor) | For Dotfuscator, SmartAssembly, Babel only de4dot-class knowledge exists; dotscope does not list them |

## 7. Caveats
- Several newest repos (x86rc/*, YuroGod, whowould, sexyiam, rasetsuu) are weeks old. Their claims beyond what I ran are unverified.
- GitHub stars and some dates for the second batch were not fetched (API rate limit).
- No .NET tooling was built or run. dotscope is ranked on its README and source tree only.
- Emulator runs happened only inside Unicorn (vmp-lazy-unpack). unthemidator never started emulating the sample.
