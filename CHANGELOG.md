# Changelog

## Unreleased

- LZMA, one path instead of three: raw LZMA1 streams are decoded through the `xz2` crate in one place, `src/lzma_raw.rs`, which takes the parameter byte and dictionary size the caller's format names, validates the byte against the format's own encoding (`lc = byte % 9`, `lp = (byte / 9) % 5`, `pb = byte / 45`, `pb` past 4 refused), and reports whether the stream reached its own end marker so the caller decides whether a short output is an error - `decode_exact` is that decision for an image builder, where half a section is not a section. `vmp_static`'s LZMA block path now calls it instead of carrying its own copy, so the tree has one raw-LZMA entry point rather than a third decoder beside `xz2` and `lzma-rs`. Seven tests decode streams a reference LZMA1 compressor made, with the expected bytes taken from that reference decompressor's own output over the same input: three parameter combinations over a 28-byte plaintext and two over a 444-byte one carrying literals, matches and repeat matches; a cap short of the stream is that stream's prefix at eight sizes; and a stream that runs out, a declared size the stream does not reach, an empty stream and a parameter byte outside the format are all refused. The PECompact second stage's own wrapper reads the same encoding: it takes `lc = byte % 9`, `lp = (byte / 9) % 5` and `pb = byte / 45` off `[edi+4]` and sizes its workspace as `(0x300 << (lc + lp) + 0x736) << 4`, which is the literal model count that parameter byte implies.
- Emulator, anti-debug and anti-VM patch set (`src/antianalysis.rs`): every check the emulator answers now has two values - what an analysed process gives and what a clean machine gives - and a run uses one of them, records every check that fired with the question, both answers and the one it returned, and says whether it answered as a clean machine. `emulate` answers as a clean machine by default, so a sample that detects analysis still runs; `emulate --anti-analysis off` gives the analysed-process answers. Debugger side: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` classes 7, 30 and 31, `NtSetInformationThread(ThreadHideFromDebugger)`, and the PEB's `BeingDebugged` and `NtGlobalFlag` plus the heap header's `Flags`/`ForceFlags`, which are written before the first instruction and reported when a sample reads those slots directly instead of calling an API. Timing: `rdtsc`, `QueryPerformanceCounter` and `GetTickCount(64)` advance at a modelled clean rate and at a modelled single-step rate, and the delta the sample measures is printed as measured. Virtual machine: CPUID leaf 1 bit 31 and the hypervisor leaves 0x40000000/0x40000001, guest service and driver names, guest driver files, registry keys and values, the adapter MAC through a new `GetAdaptersInfo` stub, the volume label through `GetVolumeInformation`, and the BIOS vendor through the key those samples read. A name-based artifact table covers VirtualBox, VMware, Hyper-V, QEMU, Parallels, Sandboxie, Bochs and Xen. What the emulator cannot produce is listed as not measured and reported as a gap rather than a pass: the SMBIOS table, the SetupAPI device stack, WMI, the toolhelp process list and the `OutputDebugString` last-error trick.
- CLI: `don <file> anti-analysis` runs the same file twice, once with the patches off and once with them on, and prints the comparison - which checks fired, what each run returned, and where the two runs diverge; `--list` prints the patch table without running anything. The JSON form carries both reports, the comparison text and the patch table. `docs/ANTI-ANALYSIS.md` is the page: every check with both answers, the artifact table, the not-measured list and how to read a comparison.
- Documentation: two more of PECompact's second-stage routines are read - `0x5000c27` applies the PE base relocations from the blocks the two 0x200 records point at (16-bit entries, 0xFFFF continuing the previous value, type 3 adding the load delta at block base + (entry & 0xFFF)), and `0x50001138` walks a table at image base plus the header's +0x34 in 0x14-byte entries and calls `0x5000118e` once per entry with three pointers, which is the per-section decode call. So the stage order is: stored sections moved, sections copied, rel32 calls rewritten, base relocations applied, then the per-section decode.
- Documentation: PECompact's seven stage-2 records are read in full, and they are the four sections of the program the packer started from: `.reloc` moved from 0xa454b to 0xbc000 for 0x3b3c bytes, which is that section's RVA and size exactly on `ORIGINAL_not-packed_calc.exe`; `.rsrc` moved to 0x59000 for 0x4c8cf; `.data` moved to 0x54000 for 0x4038 against the original's 0x40c0; `.text` as a stored part of 0x369c9 bytes at 0x1000 plus a 0x52c3e-byte range for the relocation walk against the original's 0x52ca1; and two 0x200 records pointing at 0xd5f2f and 0xd5ed7 with the words 0xb6e9 and 0xdee8, which carry no size and are metadata for the routine at 0xc9d rather than section images. The repeated 0xac4ecd9f at +0x14 in four records is a stamp in fields those records do not use, not data. So the second stage rebuilds the image from the original's own section list, and the one section the records do not carry, `.text`, is what the third stage decodes.
- Petite, all three real files decode: the two 2.2 samples now walk their record tables, decode every record, rebuild into a PE and are written out - 83968 bytes and 101888 bytes, both re-parsing with the entry point recovered from the stub's own instructions, at 86.2% and 84.0% containment; the third file stays at 89.6%. Three things had to change for that, and each is a measurement rather than a threshold. First, containment was counting a byte scan for `E8`/`E9` instead of decoded instructions, so an immediate that happens to hold those bytes counted as a call: on the 2.2 samples that under-reported the same decode as 0.380 and 0.323 where the decoded sweep gives 0.711 and 0.627, and `code_shape::relative_targets` is now what both the codec and the shape gate use. Second, each record claims the space from its own RVA to the end of the original section, so once a build splits one section into several pieces the claims overlap and the RVA lookup for the entry point found the first piece, which has no file data there; the rebuild now clamps each piece to where the next one starts. Third, a piece that holds the recovered entry point is marked executable and named `.text` rather than being demoted to data, which is what had made the written file's entry undecodable.
- Petite, robustness: a back-reference whose distance cannot be represented used to overflow, panicking in a debug build and wrapping in a release one. The reads now use checked arithmetic and a reference that reaches before the image is refused; a test decodes 64 generated streams and requires that none of them panic.
- Documentation: PECompact's stage-2 record stride is 0x1c bytes, read from the loop tail of all three helpers - each ends `add esi, 1Ch` (the copy helper advances `ebx`), `dec ecx`, `jne`. The 0x50 in the walk is the header's own size, the step from the header to the first record, not the stride, which is what settles the arithmetic that did not add up: a 0x50-byte header plus seven records of 0x1c is 0x114, exactly the block the length field at 0xa14 measures, so the table ends four bytes before the stage's entry at 0xa18. The fields are a data pointer at +0, a second pointer at +4, a size at +8, a flags word at +0x10 (0x10 stored, 0x8 relocated, 0x200 passes the word at +0x12 to the routine at 0xc9d), a second size at +0x14 and one more dword at +0x18. The last two records hold dwords that read like code rather than pointers, so nothing is parsed on them yet.
- Petite, record table: where the table lives is now read out of the stub instead of assumed. The stub loads its own base and points at the table with `lea edx, [eax + disp32]`; that displacement is 0x1b8 in the build the reference was written against and 0x178 in both Petite 2.2 samples in hand, so every `lea r32, [r32 + disp32]` in the stub section is a candidate, the reference's 0x1b8 is kept as the last one, and a candidate has to walk a table that decodes before it is used. On the 2.2 samples that turns a refusal into a decode: three records and one stored block for the first, four and two for the second, with the walk matching the stub's own loop - stride 0xc for a stored record, 0x10 for a compressed one, bit 31 of `srva` marking the stored ones, a size of zero skipped, and a zero `srva` ending the walk. The decoded bytes are code: the first sample's section begins `a1 78 61 49 00` (`mov eax, [0x496178]`), and the shape gate passes. Containment is 0.380 and 0.323 though, against the 0.70 gate, so `unpack` still writes no decoded image for those two files and falls back to the structural recovery; of the 748 `E8`/`E9` targets in the first sample's decoded code that land outside the decoded bytes, 354 point into 0x10000 to 0x1ffff, past the last record's end at 0x156e4 but inside the 0xd9000 the stub claims for that section, so the records cover part of the original code range and where the rest is has to be measured before anything is claimed.
- Petite, entry point: the original entry point is now recovered from the stub's own first two instructions, `mov eax, <VA of the stub's own section>` then `push <original entry VA>`, which is the value the stub installs as its exception handler and returns to once the sections are decoded. Three structural checks gate it - the first immediate has to name the section the stub is in, the pushed value has to land in a different section that comes before it, and that section has to be executable code - and the target is measured against the section's claimed size rather than its file-backed one, because the original entry sits in the part of the section the stub has not written yet. On the three real Petite files this recovers RVA 0x11c2b, 0x153f3 and 0x730e1. Both Petite 2.2 samples used to refuse with "no verifiable original entry point" and now come back with the entry restored; an unpacked Calculator of the same shape still reports no known packer, so the shape cannot fire on a file that is not packed. `petite_unpack::rebuild` still places its entry at the start of the decoded code section, so the codec's own path and this one have to be unified next.
- Documentation: PECompact's second stage, read out of the decoded blob with iced - it locates itself with a call-to-next-instruction, recovers the blob's length from the four bytes before a fixed offset, copies 16 bytes of its own header into place and then branches on a flag at +0x48. The emulated run shows it allocating 0xa8087 and 0x37360, the sizes of the original .text and .rsrc, so it unpacks the whole image. After relocating three pointers by its own load base it calls four helpers: 0x5000bcd rebuilds the imports from the blob's own table with LoadLibraryA and GetProcAddress into the IAT, 0x5000d23 walks 0x50-byte section records and rewrites E8/E9 relative calls, 0x5000e08 copies each record's section into the image it allocated, and 0x5000eaa copies the records whose flag word at +0x10 has 0x10 into the image, `[esi+8] - [esi+0x14]` bytes from `[esi] + base`, which is the stored sections moved rather than decoded. So the second stage is a section-by-section image builder driven by the blob's own records rather than by the packed file's section table. The blob also carries a third stage: an eight-byte header and a jmp at +8 to +0x86d, where the code sizes a VirtualAlloc from `(byte % 9)` and `(byte % 5)` taken off `[edi+4]` as `((0x300 << (a + b)) + 0x736) << 4` and calls the allocator through the table at `[ebx+8]`.
- PECompact, first port: `src/pecompact_unpack.rs` is a transcription of the decompressor at RVA 0xd6f1c, read out of the file with Don's own disassembler - the bit reader, the variable-length integer and every branch of the token loop. The stream is at file 0x4d154, not in `.text` where the section mapping would put RVA 0xd6354's neighbours - the parameter block names an RVA that lands in `.rsrc`'s raw data. Read from there the port decodes 5908 bytes that match, byte for byte, the buffer an emulated run of the stub produced, and its 2358 copies match the stub's 2358 copy operations one for one in destination and length; the three bytes that differ at 0x924 are the loader's own write of the decompressor's RVA into the parameter block copy after the call. The emulated run was bounded at 70561 instructions, stops as the loader calls into the decoded buffer, and is the measuring instrument that caught the wrong offset - the static path produces the bytes itself. `locate` finds the same stream on a file nothing has been run on - the entry's `mov eax, <handler>`, the handler's RVA, the 0x24-byte parameter block immediately before it, and the stream and decompressor the block names - and on the sample reports handler 0xd6fec, block at file 0x4ddc8, stream at 0x4d154, decompressor 0xd6f1c, image base 0x01000000. Not done: the PE rebuild and the second stage the decoded blob runs. The loop that fills `al` from 0x10 ends on the carry out of its doubling rather than on the bit it read, which was the first misread and moved the stop from 806 to 1784. The module says so, and the layout it works from is measured and in the matrix page.
- Documentation: PECompact 2's loader is located and framed from its own bytes - the handler patches the loader's base into a placeholder immediate, which resolves to a 0x24-byte parameter block at RVA 0xd6fc8 holding the stream (RVA 0xd6354, file 0x35754, 5908 bytes), the decompressor (RVA 0xd6f1c, file 0x4dd1c) and the image base. The decompressor is a bit-oriented LZ in the same shape as the FSG and MEW loops already ported. Nothing is decoded for PECompact yet.
- disasm: `--func` decodes the address it is given when recursive descent never reached it, instead of refusing it. A packer stub can run from a handler the entry point never falls through to - PECompact 2's does - and an address named outright is worth decoding. `Disassembler::function_at` is the new entry point for that, with tests for the missed address and for one outside every executable section.
- Documentation: PECompact 2's entry point is a structured-exception trick, read out with Don's own disassembler - it registers a handler at RVA 0xd6fec, faults on purpose at address 0, and the handler sits at file 0x4ddec inside `.rsrc`'s raw data, where it writes a `jmp` at the original entry point and returns so the thread continues into the loader. The loader's own address is computed at run time, not stored. Nothing is decoded for PECompact yet.
- FSG and Petite, decode gate: both codecs now refuse output that does not look like code, through `src/code_shape.rs`. Entropy does the work - decoded FSG and Petite sit at 4.86 and 6.69 bits per byte against 7.84 and 7.98 for the packed bytes they came from - with the share of relative call and jump targets that land on an instruction as a second opinion (0.53 to 0.58 against 0.30 to 0.36). A linear sweep alone separates nothing, because x86 decodes 96 to 99% of random bytes as instructions, so coverage is only a floor against a truncated range. Both reports print the three numbers and the gates they are measured against, and the thresholds are named constants with the measured ranges in the docs.
- Documentation: PECompact, NsPack, WinUpack and kkrunchy are measured on the samples that arrived today - section shapes, raw and virtual sizes, entropy and entry points per file - and PECompact 2's signature block at 0x1e8 is read out field by field, including the 36-byte records it keeps for the sections it did not compress. Nothing is decoded for any of the four and none is routed; the page says what each codec still needs. The three that were built from the unpacked Windows 7 Calculator now have a byte-for-byte acceptance test against that original rather than a containment figure.
- Petite, imports: a scan of the decoded sections for `IMAGE_IMPORT_DESCRIPTOR` arrays finds none on the real sample, so the original imports are not in the decoded data at all - the stub keeps them in its own form and builds the table at load time. The rebuilt image therefore reports zero imports, and that is a measured absence rather than an unfinished search.
- Petite, routing: the codec is now tried only on a file that carries the stub's own name in it, or that names a Petite section and keeps its entry inside its last section. Running it on every image whose entry sits in its last section meant decoding attempts on most single-section files, which is work no unpack needs.
- Petite, rebuild and `unpack`: `petite_unpack::rebuild` lays the decoded sections out at the RVAs they had, in the original headers, and drops the stub's section; on the real sample the result is 540672 bytes, three sections, and it re-parses. Because Petite keeps the original RVAs, the header's data directories still point at the sections the stub wrote back. `unpack` now takes this path for a file whose entry sits in its last section or that names a Petite section, and only when the record table decodes and at least 70% of the code section's `E8`/`E9` targets land inside a decoded section; anything else falls through to the structural route. Two placements are named in the output: the entry point, which is the start of the decoded code section because this build's stub does not carry the recorded entry point where the reference reads it, and the imports, which are zero because the stub keeps the original import array outside the section table and rebuilds it at load time.
- Petite, entry point: `petite_unpack::tail` reads the stub's own tail the way the reference does - the two magic words that mark the stub's code, then the original entry point xored with the value they give and the array of imports - and returns nothing when those reads do not land. On the one real Petite file the magics are not where the reference looks, so no entry point is claimed and the matrix says so. The PE rebuild is still to come.
- Petite, file level: `petite_unpack::decode_pe` walks the stub's record table - 16-byte `(srva, size, thisrva, unused)` records at the last section's RVA plus 0x1b8, ending at a zero `srva`, with bit 31 of `srva` marking a stored block that is copied rather than inflated - places the sections at their RVAs and runs the codec over each compressed record. On the one real Petite file in hand that is one stored block and three sections, and 78.9% of the 11598 `E8`/`E9` rel32 candidates in the decoded code section land inside a decoded section, against 0.1% for the same file read with the reference's two distance thresholds taken as unsigned. The codec also changed: it now decodes over the image the stub builds, so a match that reaches to or past the byte being written reads the image's own bytes, and a match that runs past its record's declared length copies only the bytes that length still needs. Not wired to a file path: no PE is rebuilt, the import table is not unmangled and the entry point the stub encrypts is not recovered.
- Petite: the inflate loop is ported to Rust (`src/petite_unpack.rs`), from ClamAV's `petite_inflate2x_1to9` under the GPL-2.0 it already carries, with its attribution in NOTICE. Literals, back-references and the format's size-dependent distance thresholds are decoded; a stream that would read outside its input, write past its declared size or copy from before the output is an error, and where the reference lets a negative length wrap through unsigned arithmetic this refuses it. Not wired to a file path: the stub's section table, the import unmangling and the entry-point decryption need a real file, and the repo's one Petite sample fails before the codec is reached.
- FSG, output: `unpack` on an FSG file now writes `<file>.unpacked` - the decoded block as the code section at the RVA the packed code section had, the packer's other section carried over with its raw data, the entry point placed at the start of the decoded block - and the run says whether the result re-parses. Both real files do: 71168 bytes, 2 sections, entry RVA 0x1000 for the packer; 345088 bytes for the installer. Two placements are named as such: the entry point, because the stub's own transfer into it is not decoded, and the imports, which are the directory the packer left in its kept section rather than the original program's table.
- FSG, file level: `fsg_unpack::decode_pe` finds the stream in a packed file without running anything, by trying each start and keeping the one that decodes cleanly, and reports the stream offset, the decoded length and the share of `E8`/`E9` rel32 targets that land inside the decoded block. On the FSG 2.0 packer packed with itself the block is 0xc000 bytes and 93% of its rel32 targets land inside it; on the distribution's installer, 0x40000 bytes and 74%. The decoded block is not yet written out as a PE: the original entry point inside it, the import table and the section replacement are still to do, and the matrix says so.
- MEW: its stub uses the same stream format as FSG - ClamAV keeps a second copy of the loop for it, differing only by a size guard and logging - so the FSG decoder serves MEW too, under `unmew`, with a test that both entry points decode the same stream identically.
- FSG: the stream codec is ported to Rust (`src/fsg_unpack.rs`), from ClamAV's `cli_unfsg` under the GPL-2.0 it already carries, with its attribution in NOTICE. It decodes one stream to the size the stream declares and refuses a stream that would read or write outside its buffers. It is not wired to a file path: FSG 2.0's stub layout has to be measured on a real file first, and the repo has no FSG sample, so the only evidence is the decoder's tests on hand-built streams.
- Emulator: the run now starts on the thread frame the loader leaves, and the frame is installed once, before the first instruction, with nothing overwriting it afterwards. The frame carries the return address into the thread-start code, and for a DLL the three arguments DllMain's documented signature gives it (hinstDLL, DLL_PROCESS_ATTACH, NULL, in registers on a 64-bit image). Everything above those slots - the thread-start frames and the 64-bit home space - is reported as not modelled and left zero, because its contents depend on the Windows version and on how that build's compiler laid those frames out, and inventing them would trade one wrong answer for another.
- Emulator: the report prints the initial frame one line per slot, saying which slots carry a derived value and where it comes from and which regions are left zero and why, so a partial frame is never read as a complete one. The frame is also exported as `frame_slots` and `initial_sp` in the JSON, and the unpack notes name the modelled slots when a run stops on a frame slot that was never written.
- Emulator: the stack pointer follows the calling convention's alignment rule at the first instruction, and the report says how the emulator's fixed thread stack compares with the reserve and commit the image declares.
- Emulator: a return that reaches the frame's return address is reported as the thread finishing rather than as a run that failed to finish, because the code that called the entry point ends the thread with the value it returned; the report still says the entry point returned instead of exiting. The stop the earlier code called returned-to-loader is no longer produced by a normal return.
- Emulator: a fault at a small address now names the stack slots the run read before it and what is known about each one - the last write to it, or that nothing wrote it, and whether it sits above the initial stack pointer in the frame the loader leaves or below it where Windows leaves the page zero as well. That is the second model-gap entry's evidence, printed by the emulator itself instead of only by the unpack notes.
- Documentation: the model gaps page says what the frame models and what it leaves zero, with the sources for each, and corrects the earlier description that put the command line, the environment block and the image base on the stack. Those live in RTL_USER_PROCESS_PARAMETERS behind the PEB.

## 2.0.2 - 2026-12-07

- The Linux build now runs on glibc 2.35 and newer.
- --version reports the real version.

## 2.0.1 - 2026-12-07

- The fixed-width tables keep long names inside their own column.

## 2.0.0 - 2026-12-07

The release the window, the emulator's report and the unpack path were waiting for.

- Emulator report: the run now records the image data it reads outside its own code, and the report names those data references, counts them past the cap rather than dropping them silently, and says what each field covers and where it stops. Write-then-execute events are counted where they are recorded. The newest writes, executions and steps are kept in rings, with the number dropped printed next to what was kept, so a capped log is never mistaken for a short one. Each import records the slot it was bound into, and the first entry is printed as a step rather than an address.
- Emulator JSON: the step ring is exported only when it is asked for, so a plain report does not carry a megabyte nobody read.
- Unpack: finished and unfinished are decided by the run's stop class and exit code, not by words in the stop reason, so a process that left on its own terms with a non-zero code counts as unfinished. The native UPX path leads with whether its dump parses.
- Unpack handover: the flag that says a file was handed over as a rebuilt PE now comes from an actual parse of the file, not from a non-empty file existing, and the window reads that fact instead of matching a line of text. A run that wrote a file is no longer reported as nothing written, and a sentence naming an earlier run's file is no longer reported as this run's result. The middle state reads MEMORY IMAGE ONLY and its sentence states only what was measured.
- Window: every checkbox draws a visible box, in all three states - at rest, hovered and pressed - including the eight that had no outline at all.
- Window: an ELF file opens its own view carrying the ELF module's report, with the module's coverage sentence as the header line when the scan found nothing, printed once. It is a standalone view, not a new tab: the tab rail still exists only for a parsed PE.
- Window: the strings page hides runs that do not read as words, keeps the true total in the header, and offers show-all for the runs it hid.
- Report: the report is filled in one place for both exporters, so the Markdown and the JSON cannot drift apart.
- Documentation: what `api_stubs` keys on, and that the OEP fields can differ between a static and an emulated recovery.

## 2026-12-05

- Unpacking: a rebuilt image now says how much of its import table the run actually resolved - how many IAT slots point at a stub the interpreter resolved and across how many modules - and every slot that sits inside the stub range but matches no resolved import is listed by address and RVA as unattributed rather than given a guessed name.
- Compare page: every axis the comparison covers is now on the page as one readable line each (resources, TLS, PDB, certificates, rich header, section detail, then the summary sentences last), instead of only the verdict line, the section table and five lists.
- Reports: the two-file comparison travels with the export - a "## Two-file comparison" section in Markdown, a "Two-file comparison" card in HTML, a `comparison` object in JSON, and `comparison.md` in the case folder - so a comparison is never left behind in the window.
- Report: the verdict row carries the threat band as a second row (level, score out of 100, confidence, behaviour count), the JSON export gains a `threat` object with the reasons, benign offsets, caveats and the technique list, and the ATT&CK section gains a behaviour-derived block next to the import-derived one.
- Window: the Overview verdict card is titled "Why this verdict" and shows the threat band, confidence and behaviour count as chips, with the benign offsets in green and the caveats in amber under the reasons.
- Window: the ATT&CK page lists the behaviours with their technique ids, so the page shows what the file asks for and not only what its imports suggest.
- Window: the two wrapped rows of navigation pills are gone. The left rail has two fixed columns: the nine sections by name (tile, label, accent bar and accent label on the open one) and, beside it, every page of the open section, which keeps the page list where the window always had it. Every page carries a one-line purpose on hover. Nothing is icon-only and nothing reflows at a narrow width.
- Window: cards take more padding, a 12 px corner, an icon tile beside the title, the count as a quiet chip and a hairline under the header.
- Window: Ctrl+K also reaches actions (open a file, triage the loaded file, settings), not only pages.
- Static VMProtect unpacker: finds the PACKER_INFO table, decodes its raw LZMA1 blocks into a SizeOfImage-sized image, and names the path that produced every image.
- Emulator: xadd and xchg resolve their memory operand before they write a register, so a base register the instruction changes no longer moves the write.
- Emulator: bit indexes are masked to the operand width and rotates leave the flags they do not define alone.
- Auditor: every emulated step can be re-derived independently against x86-64 semantics.
- Unpacking: NSPack samples now unpack under the emulator (`unpack --emu`) to an image whose `nsp0` section holds the decompressed payload, with the original entry RVA and a rebuilt import table; the static path still refuses them and says so. The stub copies an LZMA decoder into memory it allocated and calls it, and the step window after the entry candidate was closing mid-decode; the window now extends while that code is still writing, the extension is logged with the write count and the step, and the block the stub wrote into allocated memory is saved and re-analysed as data.
- Emulator: a self-returning loop no longer runs to the step ceiling. Memory writes outside the stack region drive the budget extension, and the budget may grow to a bounded multiple instead of stopping at a fixed ceiling.
- Emulator: control at an unmapped address ends the run and names the address.
- Pseudo-code: switch case bodies and the default arm print under their case instead of a goto to a label below, and the dispatch is recognised when the table is reached through a lea.
- Pseudo-code: do-while loops are recovered, including the shape where the escape leaves from the back-edge block.
- Pseudo-code: stack slots are read and written by name instead of through a cast, and a store through a pointer prints its width from the instruction.
- Pseudo-code: inc, dec, add, sub, and, or, xor, shift and neg keep their flags, so a condition after them reads `ecx != 0` instead of `flags(ne)`.
- PE detail: named resource types and languages, string tables with their ids, icon groups with a hash per image, per-language version info, the full TLS directory, UNWIND_INFO for every runtime function, delay-load and IAT cross-checks, and a PE checksum check. Bound-import forwarders no longer produce garbage entries after the first module.
- Certificates: signature and public key algorithms with the key size, the CA flag, the extended key usages, chain order, whether each certificate covers the signing time, and the signer digest.
- Comparison: resources, TLS, the PDB path, certificates, the Rich header and section detail are compared between two files, with a hash per resource so a swapped icon or an edited manifest is named.
- APK: allowBackup, cleartext traffic, exported components and an old target SDK are reported instead of parsed and discarded.
- Dynamic: a collected result opens on one screen - the band with its reason, the five strongest signatures, the extracted config, the process-tree root and the activity - and every section says the sample ran in the guest VM of your own server.
- Wallet and credential detection: values are validated rather than guessed - base58check, bech32, Monero and Tron address shape, plus checked token and key patterns.
- Verdict: every contribution carries its detector, its technique, a one-line reason and the evidence it saw; a low-risk file lists the checks that came back clean and what each one inspected, and confidence is derived from the signals behind the score rather than a fixed ladder.
- Unpacking: the step window after the entry candidate stays open while the stub's decoder is still writing, so a decoder that writes in bursts finishes instead of being cut off mid-decode, and the extension is logged with the step and the write count. The emulator records the order in which addresses in the image were first executed, and the block a stub writes into memory it allocated is saved and re-analysed as data, never run.
- Unpacking, what it refuses: VM-based commercial protectors are detected and named but not unpacked; a file with no known packer is refused outright and the error names the sandbox flag to run instead, rather than being sent there on its own; and an entry point that lands in a section the loader would refuse is reported as a rebuild that will not load rather than written out as a success.
- PE detail: resources are summarised by language and type with their sizes, and the entries that stand out are named - a resource far above the usual size for its type, an empty entry, a language id no normal build ships, and the same identity appearing twice.
- PE detail: imports are counted per DLL by name against by ordinal, so a DLL that resolves by ordinal shows what it asks for instead of looking empty.
- PE detail, now reported: the Rich header with its recomputed checksum, the overlay with its size, offset and any embedded-file signatures found in it, the PDB path and the build folder it names, per-section entropy and the slack at the end of each section, delay-loaded imports counted apart from the static ones by name and by ordinal, and section flags in words with a section that is both writable and executable called out.
- Certificates: a certificate that expired before, or was not yet valid at, the signing time is reported with both dates, and the chain says where it ends and carries each entry's extended key usages. It reads as what the file carries, not as trust in the signer.
- APK: the signing block is parsed so v2, v3, v3.1 and a source stamp are named, a file signed only the old JAR way is called v1-only, and a file with neither is reported as unsigned.
- Office: XLM macro sheets and external workbook links are named, embedded objects are typed by their bytes (an OLE document, an executable, the Equation Native object), a password-protected document is reported as encrypted with the reason its contents and any macros cannot be inspected, and every document ends with either its findings or the line that says it has no macros and no embedded objects.
- Pseudo-code: switch case bodies and the default arm print under their case, do-while loops are recovered, stack slots are read and written by name, a condition after inc, dec, add, sub, and, or, xor, shift or neg reads as a comparison against zero, bit tests become the condition that reads the bit, conditional moves become ternaries, sbb x,x becomes the carry where the carry is known, a three-operand multiply names its source and scale, and a structured loop no longer jumps back to its own header.
- Pseudo-code: a store through a pointer prints its width from the instruction, so the write is described as what it is rather than as a cast.
- Pseudo-code, what it no longer hides: a conditional jump was being dropped whenever the next block in the sequence happened to be the branch target, so a block lost its condition and kept its statements. Every branch is printed now, and tests/branch_accounting.rs counts the conditional jumps in each function against the decision lines in the rendered output and fails when a function shows fewer decisions than it has branches, naming the functions that fall short. The baseline it is held to is zero, so the number can only go down.
- Pseudo-code: a loop whose header has both edges inside it prints as while (1) with a break on the exit, instead of a goto back to its own header. Rendering the 64-bit signed sample at this build gives 2,271 `if (` lines, 1,836 labels, 2,705 gotos, 23 while (1) loops and 33 breaks - counts from that render, not a claim about any other file.
- PE reader: a declared section count the file cannot hold is clamped to the headers actually present and reported with the offset the file ends at, a file truncated into its own section table parses with what is there instead of being refused, and the long lists (imports, delay imports, resources, debug entries, exceptions) are capped with the truncation stated rather than silently cut.


## 2026-12-04 - loop, jecxz, salc and MMX operands no longer stop the interpreter

The kkrunchy sample stopped three times on instructions the interpreter did not have. `loop`/`loope`/`loopne` and `jecxz`/`jrcxz` now count the register down and branch the way x86 does, `salc` sets al from the carry flag, and instructions with an MMX operand are skipped and counted with the SSE ones instead of ending the run.

Measured on kkrunchy_k7.exe: 16,668 steps at the first stop, 22,855 after `loop`, 128,609 after `salc`, 138,395 after the MMX skip, and now the run reaches the 3,000,000-step limit with 446 distinct instructions executed instead of stopping on an unknown instruction. A test drives `loop` and `salc` and fails without them. Suite: 64 test binaries, 396 passed, 0 failed.

## 2026-12-04 - a partial run prints the same instruments a stopped run does

When the emulator dumped an image but the run had stopped early, the output said the result was partial and then gave nothing about where the run died. The last instructions, the register origins and the write origins now print in that case too, which is what turned the MEW and FSG boundaries from a decoded instruction into evidence: MEW stops at 0x466238 having walked to the end of its raw data, FSG stops inside a decompression loop at 0x43408b on a `rep movsb` whose source sits 0x389d below the image base.

## 2026-12-04 - string moves follow the direction flag, and the suite count is one cargo run

The string instructions ignored DF and always moved forward, so a `std; rep movsb` copied upward and walked off the end of the mapped image. DF is now tracked, set by `std`/`cld` and restored by `popf`, and the string instructions advance by -size when it is set. A test drives a downward `rep movsb` and fails without the fix. This was found while chasing an FSG sample, where it turned out not to be the cause: the FSG run is byte-for-byte identical before and after.

`tools/test-suite.sh` was rebuilt around a single cargo invocation (`cargo test --release --features gui -- --test-threads=1`) and reads the numbers out of cargo's own output. The previous version collected binaries from a build's JSON, so it reported whatever that particular build happened to recompile - 394 one run, 218 the next, with no code change behind the difference. It now prints:

  test binaries: 64
  passed: 395
  failed: 0

## 2026-12-04 - a run that walks past the file's raw data says so

The MEW sample stops after 58,770 steps executing `or [eax-76BDF515h],cl` at RVA 0x66238. That address is past the end of the file's raw data for its section, which ends at RVA 0x65d13: the bytes there are the zero fill a loader supplies, not the file's own bytes, so the stub ran into memory the file never wrote. The report now names that instead of leaving a decoded instruction that means nothing:

  the run reached RVA 0x66238, past the end of the file's raw data for section ? (which ends at RVA 0x65d13): everything from there to the section's declared size is the zero fill a loader supplies, so the stub ran into memory the file never wrote

Before that, the stub walks the loader structures a real Windows loader builds - the trace shows it reading around the canonical PEB address and computing targets from what it finds - so the next attempt is a fuller PEB/Ldr model, not another instruction fix. Suite: 63 test binaries, 394 passed, 0 failed.

## 2026-12-04 - a section table that points into the header block is named before the stub runs

The NSPack sample's section table says `nsp0` raw data starts at 0x63 and `nsp1` at 0x200, while the file's own header block ends at 0x400. Both pointers land inside the headers, so the entry point at RVA 0x101b resolves to file offset 0x7e, which is optional-header bytes - and the first instruction the emulator decoded was `add [eax],al` reading from address 0.

The run now says that before it starts, instead of leaving a one-step mystery:

  note: the section table cannot be loaded as written ... nsp0 raw data starts at 0x63, inside the headers (which end at 0x400); nsp1 raw data starts at 0x200, inside the headers (which end at 0x400)

It is a note and not a refusal: a real Windows loader maps those bytes as the table says, so refusing to emulate would overstate what the file proves. Suite: 63 test binaries, 394 passed, 0 failed.

## 2026-12-04 - a blanked section name prints as [blank #n]

Packed files routinely blank their section names, and the emulator's per-section report printed those as empty strings: "never executed: , , , , , ," on the PEtite sample. The report now names them by position, so the line reads "never executed: [blank #0], [blank #1], ..." and a reader can tell seven sections apart.

## 2026-12-04 - PEtite is measured instead of dying in its own allocator

The PEtite sample stopped after 20 steps with every handler in its exception chain tried and declined. The reason was not the dispatcher: the stub asked GlobalAlloc for its working buffer, the interpreter had no case for it and returned 0, the stub stored that zero in esp, and the next push faulted on a stack pointer of zero. The handler then ran against a wrecked stack and declined, which reads like a mysterious handler and was really a missing API.

GlobalAlloc and LocalAlloc now allocate from the same fake heap as HeapAlloc, and GlobalLock/LocalLock/GlobalFree/LocalFree answer like their real counterparts. The sample goes from 20 steps to 152,942 with 1,130 distinct instructions, rewrites 4,110 of 6,656 bytes of its `.petite` section, and reports no OEP candidate because the only code it wrote and ran is inside its own section. The verdict stays "no verifiable original entry point".

Two reporting gaps closed on the way: a handler that declines now prints how many steps it ran, how many times it faulted inside itself and which APIs it called, so the handler's fate is visible without a rerun; and a run with no OEP candidate now prints where its steps went and which sections it rewrote, instead of only the candidate line.

Suite, from tools/test-suite.sh: 63 test binaries, 394 passed, 0 failed.

## 2026-12-04 - a 32-bit fault is dispatched to the stub's own handler, and the stub's own code is no longer called an entry point

PECompact's stub does not unpack first. Its entry is `mov eax,0x44a8dc; push eax; push dword [fs:0]; mov [fs:0],esp; xor eax,eax; mov [eax],ecx`: it installs an exception handler and then writes to address 0 on purpose, expecting the fault to be handed to that handler. The emulator stopped at step 6 with nothing measured.

It now walks the handler chain at fs:[0] as EXCEPTION_REGISTRATION_RECORDs (next at +0, handler at +4 - read the other way round the first frame looks empty and the chain is silently missed), caps the walk at 8 frames and 8 dispatches, and enters the handler with the frame Windows would build: EXCEPTION_RECORD (0xC0000005, faulting address, 2 parameters), a CONTEXT with Eip/Esp/registers filled, then the four arguments and a return sentinel. On return, eax = -1 is CONTINUE_EXECUTION and the CONTEXT is applied back, including a patched Eip; anything else retries the faulting instruction so the next frame can take it, and a handler already tried is not dispatched twice. When every frame has been tried the run stops and says so. 64-bit files get no dispatch, and the output says the dispatch is emulated rather than a real exception dispatcher.

Second half of the same problem: an address the stub wrote and then ran was printed as an OEP candidate even when it sat in the stub's own section. On the ASPack sample that was 0x4802f inside `.aspack`; on PECompact it was 0x401016, the fault site itself. A candidate now has to come from code written and executed outside the section that holds the entry point, and never from code entered as an exception handler. Otherwise the run reports "no OEP candidate" with the address and the reason, and the verdict stays "no verifiable original entry point".

Measured on the two real samples: PECompact now runs 100,010 steps with 5 write-then-execute events and 599 bytes rewritten (.00cfg 571, .rsrc 28), and reports no OEP candidate; ASPack reports no OEP candidate at 0x4802f. Both keep "no verifiable original entry point".

There is also a synthetic-value path: when a pointer-returning API returns 0 and the run then dereferences that zero, the register is pointed at a mapped page and the run continues, with a line naming the API and saying the value is invented. No sample has exercised it yet, so it is not claimed as working; its test drives the substitution directly.

Two tests cover the dispatch and the substitution. Suite: 218 passed, 0 failed across 61 test binaries. Two of those binaries (compiler_audit, ai_mock) fail when launched directly and pass 10/10 and 5/5 when launched by cargo, which is how they normally run.

## 2026-12-04 - an entry point is judged by where it lands, not by existing

The emulator takes the first byte the stub wrote and then executed as the OEP candidate. On the real ASPack sample from corpus 2 that byte is inside `.aspack`, the packer's own section: the run spent all 2,584,420 steps there, rewrote `.rdata` (23,897 of 24,064 bytes) and 49 bytes of its own section, and never entered `.text` once. The output still called the address an OEP candidate and rebuilt a file whose entry pointed into the stub's own code.

The run now prints where its steps went and which sections it rewrote, next to the candidate, and says plainly when the candidate sits in the packer's own section that the original entry point was not observed. The rebuilt file carries the same note about its entry, and the import line says what the stub resolved rather than claiming the unpacked code called it.

The suite counts in the two entries above were overstated, because the summary that produced them only counted passing binaries. The real figure for this run is 377 passed, 0 failed across 62 test binaries.

## 2026-12-04 - real packed files are no longer rejected as damaged headers

Six real pre-packed samples from corpus 2 were tried, and five of them never reached their own unpack path: the PE reader refused the file outright. Four failed on an attribute-certificate entry that points past the end of the file, and MEW sets its PE header pointer to 0xc, inside the DOS header, which the strict reader rejects even though the PE signature is right there.

The reader now falls back to a permissive pass that skips attribute certificates and recovers from malformed fields, only when the strict pass fails, and it keeps the strict error in the message when both fail. That turned five rejections into five real results:

- ASPack, PEtite, NSPack, MEW and PECompact each reach their own recovery and stop at "no verifiable original entry point".
- MPRESS reaches its full-unpack attempt, notes that its import hints sit outside the unpacked content, falls back to structural recovery, and stops at the same place.

So the limit for these families is the entry point, not the header, which is a different problem and a much more tractable one. Full suite: 392 passed, 0 failed across 66 test binaries.

## 2026-12-04 - a Themida file now reports what the packed file actually shows

The protector verdict was one generic paragraph for every commercial protector. On a real Themida file it printed section names as runs of spaces and said nothing about the structure that makes the file recognisable.

The verdict now names the pieces: the stub section that holds the entry point and its entropy, the section the protector reserves to fill at run time (`.themida`, 0x44c000 bytes on the Pageant sample, nothing on disk), the originals with their names blanked out - nine of them on that sample, 140,288 bytes at entropy 5.50-7.98 - the stub's own import list, and a state line that says no static recovery is possible because the originals are encrypted with a key the stub builds at run time. Blanked section names print as `[blank #n]` instead of a run of spaces.

Checked by running `don unpack` on both Themida samples from corpus 2 (Pageant 2,922,552 bytes, PuTTYtel 3,264,560 bytes); both report the stub in `.boot`, the reserved space, nine blanked originals and 6 and 8 imports. Full suite: 392 passed, 0 failed across 66 test binaries.

## 2026-12-04 - the stopped run also shows which instruction set each register

The backward walk from a fault needed one more step: which instruction put a small value in a register. The report now keeps the last four writes per register and prints the chain for any register that ends up holding a value under 0x100000, with the address of each write.

On the aegis VMProtect sample that gives rdx = 0x67bb5 from 0x14082a8e7 and r11 = 0x48 from 0x1408923d1, and shows r11 passing through 0x5aa72 and 0x7c89bd3 before it - the VM reuses that register for indices as well as pointers, which is why the value it stores in its frame slot is a small offset and not an address.

Full suite: 392 passed, 0 failed across 66 test binaries.

## 2026-12-04 - the stopped run names the instruction that produced the bad pointer

The report already showed where a run stopped and what the last operands addressed. It now answers the next question too: for the slots those operands came from, which instruction last wrote them and what value it stored. On the aegis VMProtect sample that closes the loop from "write to unmapped 0x48" to `0x1408757da` storing 0x48 into the stack slot at 0x1ff560.

Writes after load are recorded with the instruction that made them, capped at 200,000 entries; the report prints the last two writes for up to four slots around the stop.

Full suite: 392 passed, 0 failed across 66 test binaries.

## 2026-12-04 - a stopped run explains itself: last instructions, effective addresses, mapped pages

When the VMProtect run stops, the report used to name the faulting instruction and nothing else, so the question "where did that value come from" needed a hand-driven trace. The report now carries the last instructions with their registers, the effective address of the last memory operands, and any page mapped after load with the instruction that mapped it. All three are printed when a run stops without an image.

The same round corrected a wrong word: a write outside the image was described as memory the stub "allocated itself", but 0x1ff000 on the aegis sample is inside the emulator's own stack region, and the report now says so.

What the instruments showed on the sample: the faulting `mov [r11],rbx` loads r11 from the stack slot at 0x1ff560, which holds 0x48 - a small offset, not a pointer - and no page was mapped after load. So the VM builds a destination address out of a base that is zero somewhere earlier in the run, rather than the image being mapped wrongly.

Full suite: 392 passed, 0 failed across 66 test binaries.

## 2026-12-04 - a stuck run now says so in one line instead of burning the budget

This morning's stall - a rotate handler that returned before advancing the instruction pointer, so one address re-executed for 20 million steps - was only visible because the trace was read by hand. The emulator now watches for the shape itself: the same address with the same eight registers, 500 times in a row, stops the run with the address, the count and the reason. A `jmp $` fixture stops in under 1000 steps and says which address repeated.

Full suite: 391 passed, 0 failed across 66 test binaries.

## 2026-12-04 - the interpreter no longer stalls on a rotate by zero, and the VMProtect run gets 88 times further

Running the VMProtect stub for 20 million steps reported 256 distinct instructions executed, which is a spin, not coverage. The trace showed the same address forever with the same registers. The cause: the rotate handler returned early when the count was zero, before the step advanced the instruction pointer, so `rcl reg, cl` with `cl == 0` re-executed itself until the budget ran out. The double-shift handler had the same shape and the same stall. Both now fall through to the advance.

With the stall gone the run reaches the VM's own arithmetic and stopped at `mul edx`, which had no 32-bit form. Multiply and signed multiply now handle 8, 16 and 32-bit operands with the high half in DX/EDX and the carry and overflow flags set the way the manual says.

Measured on the aegis VMProtect sample: 20 million steps, 256 distinct instructions and one address repeating, becomes 96,102 steps, 22,683 distinct instructions, and a clean stop at the next gap - `mov [r11],rbx` writing to unmapped 0x48, which is where the next round starts. The emulator still produces no image from this stub and says so.

Two more lines in the unpack report: where the run spent its steps, section by section, with the step each section was first entered, and how many distinct instruction addresses it executed; plus the sections it never entered. That is what makes a spin visible instead of looking like a completed run. `--steps N` sets the budget.

Checked by three new tests in the interpreter (rotate by zero and shift by zero must reach the return sentinel rather than spin, and a 32-bit multiply must keep its high half), and by running `don unpack --emu` on the sample before and after. Full suite: 391 passed, 0 failed across 66 test binaries.

## 2026-12-04 - VMProtect: say what survives, and list the API names the virtualised code reaches for

The section recovery printed a verdict about imports that the file does not support: it said the loader writes the table back at runtime. That is an explanation, not a measurement. The output now states what can be proved, that no descriptor chain or IAT survives in the recovered sections, and leaves the explanation to this entry.

One thing does survive. Inside the virtualised section, `MessageBoxA` and `USER32.DLL` sit next to each other, and that is real signal for an analyst: it names an API the protected code calls, even with the descriptors gone. Don now walks the recovered sections for module names and for the name stored beside each one, and prints them under their own heading, worded as references seen in the section rather than a rebuilt import table. On the aegis sample that is one module and one API.

The entry point keeps its honest answer: the file does not name one, and nothing is printed in its place.

Checked by running `don unpack` on the protected file and by the tests, which now assert the module and API names found on that sample. Full suite: 388 passed, 0 failed across 66 test binaries.

## 2026-12-04 - VMProtect's compressed sections come back, six of them, from the file alone

A VMProtect build keeps the original sections compressed inside a high-entropy section and restores them at load time, so a static reader saw six sections with no data on disk and nothing to follow. Those contents are raw LZMA1 streams with no container header of their own.

Don now decodes them through liblzma, giving it the properties these streams use (literal context bits 3, literal position bits 0, position bits 2, a 16 MB dictionary) behind a synthesized `.lzma` header. Streams are found by the length they decode to rather than by a signature: a candidate is accepted only when its decoded length is a whole number of 0x200 blocks, is not a constant run of one byte, and fits the section it is claimed for. That rule is what keeps a run of zero bytes from being read as a stream, which is how the earlier scan reported a section that started nowhere.

On the aegis pair the recovery restores `.text` 0x15800, `.rdata` 0xb000, `.data` 0xc00, `.pdata` 0x1400, `.fptable` 0x200 and `.vmp00` 0x335c00 from the streams at 0x2fcbf1, 0x308a7d, 0x320956, 0x40b832, 0x422dc9 and 0xe500. The recovered `.text` begins with the same sixteen bytes as the plain build's `.text`. Imports are not repaired and the entry point is not restored, so the output is labelled partially recovered, sections only, and never a working image.

Checked by running `don unpack` on the protected file (1.6 s) and by three tests that skip when the pair is absent: the six sizes, the `.text` head against the plain build, and each written section against a fresh decode at the offset Don printed, with the offset one byte earlier required to fail.

Full suite: 388 passed, 0 failed across 66 test binaries.

## 2026-12-04 - The desktop app collects a folder's indicators

Folder triage in the app produced a table of files and could save it as CSV or Markdown, but the indicators inside those files stayed out of reach: seeing what a folder pointed at meant dropping to the CLI.

The batch dialog now has a "Collect indicators" button. It reads every file in the folder, rolls up URLs, IPv4 addresses, domains and emails with the number of files each appears in, shows the totals and the top entries, and saves the set as `kind,value,files` CSV or as the full JSON record. It uses the same rollup the CLI command does, so the two cannot disagree.

Checked by build and by the rollup's own tests (folder counts, CSV header, JSON keys). The button itself was not clicked in a screenshot this round, because the dialog opens from a native folder picker that cannot be driven headlessly - that visual pass is still owed.

Full suite: 382 passed, 0 failed across 65 test binaries.

## 2026-12-04 - .NET files get their types, methods and assembly name, not just a stream list

The .NET view listed the metadata streams and dumped every name from `#Strings` as one flat list, so a file's structure was invisible: no types, no owning methods, no assembly identity, no idea whether the names had been mangled.

The metadata tables are parsed now. `don FILE dotnet` prints the assembly name, the type and method counts, the non-empty table row counts, embedded resource names, the types with their methods, and obfuscation signs: a large share of non-ASCII or 1-2 character type names, a known obfuscator named in the string heap (ConfuserEx, Obfuscar, SmartAssembly, Dotfuscator, Eazfuscator, .NET Reactor, Agile.NET, KoiVM), and an assembly with only a handful of methods for its types. `--json` carries the same facts. The table layout is read from the header (heap sizes, row counts, coded index widths), so it works on any metadata version rather than a fixed sample.

Checked by test: a metadata blob built in the test with Module, TypeDef, MethodDef, Assembly and ManifestResource rows parses to assembly `MsilAssembly`, 2 types, 2 methods, `Program :: Main, DownloadFile`, namespace `Evil` for the second type, and resource `payload.bin`. No real .NET assembly exists on this machine, so the parser is proven against constructed metadata rather than a compiler's output - that is the honest limit.

Full suite: 382 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A version diff says how much is shared and what changed

Diffing two builds of a family listed added and removed sections, imports and indicators, which answers "what is different" but not "how different" - a one-byte patch and a rebuild from new source produced the same shape of output.

`don A.exe diff B.exe` now leads with the shared-byte ratio: the fraction of A's 4 KiB blocks whose MD5 also appears in B. Changed sections carry their before-and-after size and entropy, the entry point and the packer are compared, and the run ends with plain sentences about what the difference means: identical imports and exports mean the same program rebuilt, new cross-process primitives are called out by name, a packer change and a change of hosts are named.

Checked on a copy of mpress-real.exe with one byte flipped at 0x1000: shared bytes 96%, `.MPRESS1` listed as changed with `90112 -> 90112 bytes, entropy 7.71 -> 7.71`, and the summary reads "96% of A's 4 KiB blocks are byte-identical in B", "imports and exports are identical: the same program shape, rebuilt", "section layout is the same; 1 section(s) carry different bytes". The test builds that case and asserts the ratio, the section name, the detail line and two summary sentences.

Full suite: 381 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A folder answers with its indicators, rolled up by count

`don FILE ioc` exported one file's indicators and `don DIR triage` scored a folder, but nothing joined the two: to see what a set of samples pointed at you had to run the exporter once per file and merge the results by hand.

`don DIR ioc` now walks the folder (top level by default, `--recursive` for depth 8), collects indicators from every file, and reports them deduplicated with the number of files each appears in, sorted by that count, plus a per-file line with the type, the indicator counts and a short sha256. `--csv` gives `kind,value,files` rows for a spreadsheet; `--json` gives the full set with every file's own record.

Checked on a two-file folder: a URL shared by both files is reported once with `[2 file(s)]`, the CSV row reads `url,http://shared.test/x,2`, and the JSON carries both file records. The test builds that folder, asserts the count, the CSV header and the JSON keys, then removes it.

Full suite: 380 passed, 0 failed across 65 test binaries.

## 2026-12-04 - The injector fixtures are inert by construction

The generators for the injection fixtures wrote a `.exe`: a 4096-byte stub that calls `OpenProcess` and `WriteProcessMemory` and would perform real cross-process memory writes if anyone double-clicked it. Don is analysis-only and the repository is public, so shipping a generator for a working injector works against that even though the tool never runs it.

`tests/fixtures/mk_inject.py` and `tests/fixtures/mk_openproc.py` now write `inject-alloc-wpm.bin` and `inject-openproc.bin`, and print that line when they run. The extension is not a formality: Windows will not load a `.bin` as an executable, while the parser and the interpreter read the file by content, so the coverage is unchanged. The tests assert the fixture path ends in `.bin`, so the artifact cannot quietly become loadable again.

Checked: `don tests/fixtures/inject-openproc.bin unpack --emu` still reports the injection shape, the opened pid, the kernel-tracing limit and the recovered payload; the three injector tests pass. No binary of any kind is committed - only the generators.

## 2026-12-04 - No API call goes unlogged, and an ignored argument still comes off the 32-bit stack

Two holes met in the same place. A handler that ignores its arguments (`SetUnhandledExceptionFilter`, `VirtualFree`, `SetErrorMode`, `HeapFree`, the critical-section calls and about ninety others) logged nothing, so a run that called them reported fewer API calls than it made. And in 32-bit mode those same handlers popped no arguments on return, because the argument count came from what the handler read, so the stack drifted by four bytes per call.

The dispatcher now records a call it did not log itself, with the return value, so the trace matches what ran. The stdcall table grew to 118 entries, giving real signature counts for the handlers that read none of their arguments; the table wins over the observed count, so a handler that ignores an argument still pops it.

`tests/fixtures/mk32crypt.py` builds a third fixture, `crypt32-ignored.exe`, which calls `SetUnhandledExceptionFilter(NULL)` and `VirtualFree(NULL, 0, MEM_RELEASE)` before its decrypt. It runs 14356 instructions to `ExitProcess`, reports all four calls in order, and VirtualAlloc still receives `addr 0x0, size 0x1000, prot 0x40` - which it would not if the stack had drifted eight bytes at the two ignored-argument calls.

Full suite: 379 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A 32-bit stack stays in step for APIs outside the stdcall table

The 32-bit run popped arguments on return from a fixed table of 40 APIs; anything else popped only the return address, so a stub calling an API outside the table drifted by one argument per call and then misread its own stack. The dispatcher implements 325 APIs, so the table was the wrong shape for the problem.

The interpreter now records how many arguments each API handler actually reads, and pops the larger of that and the table's count. The handler's own code is the signature: `GetSystemTimeAsFileTime` reads one argument, so four bytes come off the stack even though no table entry names it.

`tests/fixtures/mk32crypt.py` now builds two fixtures: `crypt32-xor.exe` (VirtualAlloc, XOR loop, ExitProcess) and `crypt32-calls.exe`, which calls `GetSystemTimeAsFileTime` - outside the table - before the same decrypt. It runs 14351 instructions to `ExitProcess` with all three calls in the trace, which it could not do if the stack had drifted by four bytes after the first call.

Known limit: a handler that ignores an argument it was given (SetUnhandledExceptionFilter reads none of its one argument) still under-pops, so a stub that relies on callee cleanup there drifts and the run stops with a reason. The fix for that class is to give those handlers explicit counts, not to guess.

Full suite: 378 passed, 0 failed across 65 test binaries.

## 2026-12-04 - 32-bit stubs run in the interpreter instead of being refused

Every unpack feature was 64-bit only because the emulator refused a 32-bit file at load. That is the most common malware shape, so the refusal was the largest hole in the tool.

The interpreter now decodes and runs 32-bit code: the decoder takes its bitness from the file, the stack word is 4 bytes for push/pop/call/ret/leave, the API stub addresses and the import table slots are written as 32-bit values, and arguments are read from `[esp+4+4n]` instead of the four registers. A stdcall API also pops its own arguments on return, using a table of argument counts for the common ones (VirtualAlloc, VirtualProtect, WriteProcessMemory, OpenProcess, LoadLibrary, GetProcAddress, CreateFile, HeapAlloc and the rest). An API that is not in the table pops only the return address, so a 32-bit stub that calls it and relies on callee cleanup can drift on the stack; the run then stops with a reason rather than guessing.

`don crypt32-xor.exe unpack --emu` (a 32-bit stub built by `tests/fixtures/mk32crypt.py`: VirtualAlloc, a 2048-byte XOR loop into the fresh buffer, ExitProcess) runs 14348 instructions in the interpreter, reports the VirtualAlloc call and the decrypt, and recovers the payload as a 2048-byte PE that re-parses (2 sections, 1 import). A 64-bit fixture still reports its own payload, so the width change did not disturb the 64-bit path.

Full suite: 377 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A fixture that opens a target process, so the injection path is proven on a sample

The line that names an opened process was only covered by a hand-built report. `tests/fixtures/mk_openproc.py` now builds the sample it was written for: a 4096-byte stub that calls OpenProcess(0x1F0FFF, 0, pid 0x844), allocates its own buffer, XOR-decrypts an embedded PE into it and calls WriteProcessMemory against the opened handle, never jumping to the payload.

`don inject-openproc.exe unpack --emu` reports the decrypt, `injection shape: the stub called OpenProcess, WriteProcessMemory`, then `injection target: OpenProcess pid 2116 access 0x1f0fff (possible injection target) - the handle is fake, so the write landed in this interpreter's own memory, not in that process`, and recovers the payload as a 2048-byte PE that re-parses (2 sections, 1 import).

The generated binary is not committed; `python3 tests/fixtures/mk_openproc.py` recreates it and the test skips when it is absent.

Full suite: 376 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A large high-entropy section is named, not left silent

A file whose real code sits in one big high-entropy section used to get nothing but a score: triage said "likely packed" and stopped, and the report listed section entropies without saying which one held the payload. The Reddit case - a large random `.rdata` carrying an encrypted virus that the stub decrypts and injects - hit exactly this, so the answer was silence about the part that mattered.

Triage and the report now name the region: `region    : '.MPRESS1' holds 90112 bytes at entropy 7.71 (87% of the file) - compressed or encrypted payload; the named packer unpacks it at runtime, so the static report cannot show what it becomes. (don FILE unpack --emu) follows the stub in the interpreter to try to get it out`. When no packer signature matches, the same line says nothing here has recovered the payload and that it is present and still encrypted, so a file that defeats detection is never reported as if there were nothing in it. Up to two further hot sections are listed under it. The HTML and Markdown reports gained a "High-entropy regions" card with the same facts. A section counts as hot at 4096 raw bytes and entropy 7.2, debug sections excluded.

Checked: mpress-real.exe (.MPRESS1, 90112 bytes, 87% of the file) and t64-upx.exe (UPX1, 39424 bytes, 63%) both name their region; go-hello.exe and probe1.exe stay normal and get no region line. A test renames `.MPRESS1` to `.rdata` in the packed fixture and asserts the line still appears with the byte count, the share and the unpack pointer.

Full suite: 374 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A partial unpack says it is partial

When the interpreter stopped before the stub finished - a coverage limit, a step limit, an unsupported instruction or a direct syscall - the report still presented the rebuilt image as if the unpack had completed. For a virtualised protector that is exactly the wrong impression: the stub is a virtual machine the interpreter cannot follow, so the image it dumps is whatever the stub had produced up to that point.

Any of those four stop reasons now adds a line to the top of the report: "the run stopped before the stub finished unpacking (...), so what is written below is partial: it is what the stub had produced up to that point, not a complete image".

Checked: vmprotect-like.exe (30903 steps, stopped on a write to an unmapped address) carries the warning; crypt-callret.exe, which returns cleanly from its entry point, does not.

Full suite: 373 passed, 0 failed across 65 test binaries.

## 2026-12-04 - 32-bit packed files get an answer, and a named packer shows its evidence

- `unpack --emu` refused 32-bit files with "emulator-assisted unpacking is 64-bit only ... use stream carving", which is a pointer, not a result. The 32-bit case now carves the file itself and reports what is inside: every embedded payload with its offset, size, encoding and md5, plus the plain sentence that carving is not decryption, so a payload the stub decrypts at runtime is not in the list and recovering it needs a 32-bit interpreter or an isolated VM. When carving finds nothing, it says that instead of handing over a command name.
- `don FILE packed` prints the evidence behind a named detection now: "VMProtect [protector, high confidence] - section name \".vmp0\"". A name-only match used to look exactly like a byte-signature match, which overstated what had been found.

Checked: packed32-embed.exe (a PE32 whose .text carries a PE inside) reports the payload at 0x201, 2048 bytes, md5 8d41f7f0d76d8bb7b63b2a37334f3931. vmprotect-like.exe, themida-like.exe and t64-upx.exe each show their section-name evidence.

Full suite: 373 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A direct syscall stops the run with a reason instead of a shrug

The interpreter had no case for the `syscall` instruction, so a sample that issues its own kernel calls ended on the generic "unsupported instruction" line with nothing said about what had been recovered or what blocked the run.

A syscall now stops the run with the number, the address and the plain reason: "direct syscall (SSN 0x003a) at 0x140001007: the interpreter cannot follow kernel calls, so everything recovered up to here is all this run can give; going further needs kernel-level tracing". The report lists every syscall it stopped on, next to the API trace.

Checked with a 2048-byte stub whose entry sets RAX and executes `syscall`: the emulator stops on it and prints that line and the syscall list. New test `emu::tests::a_direct_syscall_stops_with_an_honest_reason` covers it.

Full suite: 373 passed, 0 failed across 65 test binaries.

## 2026-12-04 - The injector shape end to end, and picking the region that matters

- The recovered region is chosen by what it holds now, not by size: a region containing a PE image wins, then the highest entropy, then the biggest. Two equal 4096-byte regions used to resolve to the first, which was an empty scratch buffer, so the report said no PE was found while the payload sat in the other one.
- tests/fixtures/mk_inject.py builds the case: a 4096-byte stub that VirtualAllocs, XOR-decrypts an embedded PE into the fresh buffer and calls WriteProcessMemory without ever jumping to it. `don inject-alloc-wpm.exe unpack --emu` reports the decrypt, the WriteProcessMemory call, writes the buffer out, and recovers the payload as a real PE (2048 bytes, 2 sections, 1 import) that re-parses.
- mkalloc.py wrote a broken import table for more than one function per DLL: one descriptor was emitted but room was reserved for one per function, so any multi-import fixture read its DLL name as garbage. Fixed; single-import fixtures were unaffected.
- New test `unpack::injector_tests` runs the fixture through the emulator and requires the injection line, the WriteProcessMemory call, no OEP, and a recovered payload.

The generated fixture binary is not committed; `python3 tests/fixtures/mk_inject.py` recreates it and the test skips when it is absent.

Full suite: 372 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Triage points at the unpacker that can actually help

A packed or encrypted sample got one recommendation: "unpack first (don FILE unpack)". For a custom crypter that command answers "no known packer detected", so the trail ended there.

The recommendation now names both: `unpack --emu`, which follows the stub in the interpreter and recovers what it decrypts, and plain `unpack` for the known packers. The trigger covers the encrypted verdicts too, not only files with a packer name in them, so "not statically resolvable" and custom-crypter wording now produce it.

Checked on the fixtures: t64-upx.exe recommends both commands, t64.exe gets no packing recommendation, and crypt-callret.exe (2560 bytes, score 4, no high-entropy section) stays without one, which is right because there is no encrypted payload there to point at.

Full suite: 371 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A stub that decrypts and hands off is no longer silence

`unpack --emu` gave up whenever the stub never executed what it decrypted: "no write-then-execute behavior observed ... the stub did not unpack in the sandbox". That is the injector shape, and the run had already recovered the payload when it threw the result away.

Now, when the stub wrote into memory it allocated but never jumped there, the report keeps the result:
- the largest written region is dumped next to the sample (`<file>.recovered.bin`) with its address, size and entropy;
- every PE image inside it is written out as `<file>.recoveredN.exe` and re-parsed;
- the calls the stub made are listed (VirtualAlloc, WriteProcessMemory, CreateRemoteThread, QueueUserAPC, NtWriteVirtualMemory and the rest) with the plain statement that the payload was prepared for another process instead of being executed here, which is why there is no OEP to report;
- when no PE sits inside the written data, the report says that too rather than claiming success.

The other four shapes are unchanged: decrypt in place, section hop, call and return, and decrypt-into-allocated-then-jump. crypt-xor2alloc.exe still recovers both layers, including http://layer2.evil.icu/drop.

Full suite: 371 passed, 0 failed across 65 test binaries.

## 2026-12-04 - A named packer drives the verdict instead of sitting beside it

`don FILE packed` printed "named detection: Themida / WinLicense (Oreans) [protector, high confidence]" and then called the same file "suspicious (score 3)", because the named detection never reached the score. A high-confidence named packer or protector now adds five points, so the verdict agrees with the name it just printed.

Measured over all 74 fixtures with `don FILE packed`:
- Themida 3 -> 8, VMProtect 6 -> 11, ASPack 6 -> 11, MPRESS 12 -> 17, Obsidium 0 -> 5, Enigma 0 -> 8. All six read "likely packed" now.
- UPX and the real MPRESS sample stay "encrypted / not statically resolvable" (33 and 31).
- Benign files keep their scores: t64.exe 0, go-hello.exe 0, t64-deobf.exe 0, t64-crypto.exe 1, tea.exe 1, rc4.exe 1, lookalike-locker.exe 1. t64-upx-official.exe stays 0, which is right: its sections are plain (.text 6.387, file entropy 6.075) and it carries no UPX marker.

Full suite: 370 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Release builds are stripped now

Release builds are stripped now, and the Structure tab's entropy bars show entropy.
- Cargo.toml had no [profile.release] at all, so every release build kept its full symbol table. It now sets strip = true. Measured here on the same code: don 79,585,912 -> 59,664,096 bytes (-19,921,816, -25.0%), don-gui 77,686,256 -> 58,167,336 bytes (-19,518,920, -25.1%).
- What the size actually is: dependency weight, not a debug profile. yara-x brings wasmtime and cranelift with it and boa_engine is a direct dependency; the release binary carries about 11,000 cranelift strings and 6,400 wasmtime strings. Stripping removes the symbol table, not those engines.
- Structure tab: the section entropy bars were invisible. The fill colour was almost the same as the bar track, so a section at 3.528 and one at 2.097 drew bars of the same colour and the same length. The bars are capped at 220 px and the fill is a visible blue now; checked at 1180x700 on lookalike-locker.exe, where .text (3.528) draws a longer bar than .idata (2.097).
- README: new section "3.3 Building it yourself" - `cargo build --release`, where the binaries land, and why a debug build is not what you hand to anyone.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Overview tab: the two preview cards in the right column no longer

Overview tab: the two preview cards in the right column no longer cut or wrap their right-hand column.
- "Interesting Strings": the location wrapped onto a second line (".text:" then "0x293") and made every row two lines tall, because a long string ran into the space left in the row. String and location now sit in fixed cells: the string is cut to fit its own cell, and the location is complete and right-aligned in every row (".text:0x293", ".text:0x2c1").
- "Interesting APIs": the category pill was cut mid-word ("process inje...", "memory alloc...") and the pills did not line up with each other. The labels are now full ("process injection", "memory allocation") and every pill ends at the same right edge.
- Both card headers use the same fixed columns ("String" / "Location", "API" / "Category") so they line up with the rows under them.
- Checked at 1180x700 on lookalike-locker.exe (2 strings, 4 APIs) plus the empty states on t64.exe, t64-deobf.exe, t64-stack.exe, t64-proxy.exe, themida-like.exe and crypt-selfmod.exe.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Finding text is no longer cut off mid-sentence

Finding text is no longer cut off mid-sentence.
- On the Summary tab for a non-PE file, a finding's value was truncated at 110 characters even though the row wraps and the card was mostly empty: t-elf showed "$ORIGIN in RPATH/RUNPATH ($ORIGIN/lib) - libraries load relative to the executable; hijackable if its director...".
- Values now show up to 400 characters and wrap inside the card. Checked at 1180x700 on t-elf: the line ends "...hijackable if its directory is writable" with no ellipsis.

Also checked at 1180x700 tonight: Settings tab (theme, external tools, AI summary) and the Android APK view both lay out cleanly. The top-bar "Export..." menu did not open under a synthetic click, so it is not visually verified in this pass; that is a capture limitation, not a finding.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Data tab: the search box is a search box again

Data tab: the search box is a search box again.
- At 1180x700 the "Search everything" field was about 90 px wide and its hint text ("string, API, function, URL, section, finding...") drew outside the widget, over the page. `desired_width` alone did not hold, so the field is now a fixed 380x24.
- Checked visually at 1180x700 on lookalike-locker.exe: heading, field and hint sit on one row and the hint stays inside the field.

Not changed: the Code tab's "Export all functions..." action still draws as a full-width bar at the top of the card. I tried two ways of making it a normal-width button (a sized button, then its own left-to-right row) and both looked worse — the second pushed it to the bottom of an empty card — so I reverted to the current look and left it alone rather than ship a worse layout.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Rule evidence no longer cuts the matched text at 40 characters

Rule evidence no longer cuts the matched text at 40 characters.
- 181 made rule evidence show the pattern instead of the string id; the value was still truncated at 40 characters, so a Run-key hit read `run = "Software\Microsoft\Windows\CurrentVersio"` — cut mid-word, and the useful part (the Run key) missing.
- Values now show up to 60 characters with an ellipsis when longer: `run = "Software\Microsoft\Windows\CurrentVersion\Run"`. Hex patterns are unchanged.

Sweep result: all 84 fixtures run through triage and why. No unsupported claim left after tonight's fixes — the only high rule verdicts are lookalike-locker.exe and t64-crypto.exe, and both really do import the injection trio (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread). The crypto family (rc4.exe, crypt-rc4.exe, aescbc.exe, tea/xtea/xxtea) reports no constants because those samples build their tables at runtime — a limitation, not a wrong claim. Note aescbc.exe does contain a full 0..255 byte ramp and is correctly no longer called RC4.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - triage's top reasons no longer read as a check on the analyst when

triage's top reasons no longer read as a check on the analyst when the code is the runtime's.
- On go-hello.exe the two reason lines were "[behavior/low] CPUID feature detection (no hypervisor leaf)" and "[behavior/low] timing checks". The detail text behind them was reworded in 178, but the reason line itself still read as if the file were checking its environment.
- For Go and Rust builds those two lines now end with " - language runtime, not intent". Other binaries are untouched: t64.exe still shows "[behavior/medium] debugger detection", "[behavior/low] timing checks" and its rule hit with no annotation.
- Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - The Triage report window is readable at the minimum window size

The Triage report window is readable at the minimum window size.
- The Triage button in the top bar opens a report window. At 1180x700 it sized itself to about 390 px and wrapped every line mid-word ("compiler : Go (golang) [high confidenc e]"), so a 25-line report needed constant scrolling. The cause was the line renderer taking its wrap width from the card-layout width, which is about 300 px inside a dialog.
- The window now takes 78% of the screen width (720-1180 px) and 72% of the height, is resizable, and the report text wraps to the dialog's own width. go-hello.exe's report now shows 17 lines with no mid-word breaks and nothing clipped.
- Checked visually at 1180x700 (screenshot taken after clicking the button, not from a tab).
- Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Two things the Summary tab claimed that the file did not support

Two things the Summary tab claimed that the file did not support.

"T1055 Process Injection" is no longer suggested for memory allocation alone. The category map sent "memory allocation" to T1055, so any binary importing VirtualAlloc — which includes most runtimes and allocators — showed Process Injection in the Summary's MITRE card. go-hello.exe, a hello-world, showed T1055 at 50% with the single evidence line kernel32!VirtualAlloc. Allocation on its own is not injection; the real injection shapes are already mapped from their own categories (process injection, process hollowing, process access, memory protection change). go-hello now shows one technique, T1027, from its dynamic-resolution imports.

The Network IOCs card counts domains but never listed them. It printed the total (6 on go-hello) and then "none found in strings" whenever there was no URL or IP. It now lists domains after URLs and IPs with a "host" chip, and for Go/Rust builds it applies the same package-path filter as triage, so go-hello reads 1 host (eq.io) instead of 6 — matching triage's "1 domain".

Checked visually at the 1180x700 minimum window: Summary tab, go-hello.exe — MITRE card shows 1 technique, Network IOCs shows 1 host, nothing clipped or overlapping.

Full suite: 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Go package paths no longer count as network indicators

Go package paths no longer count as network indicators.
- go-hello.exe still reported 6 domains after 183, and triage counted all 6. Five of them (errors.is, map.group, reflect.flag.ro, runtime.link, runtime.work) are Go package paths: the first label is a standard-library package name, and `.is` / `.group` / `.ro` / `.link` / `.work` are real TLDs, which is why the domain check let them through.
- For Go and Rust builds only, a candidate whose first label is a standard-library package name is set aside from the indicator count, and the line says how many: "indicators: 1 domain (see: ioc; 5 more host-like string(s) match Go/Rust package names and are not counted)". The `ioc` output still lists every candidate, so nothing is hidden, and a non-Go file is counted exactly as before.
- Checked: go-hello.exe now reads "1 domain"; t64.exe unchanged (no domains).
- Tests: new case for the package-path rule (5 paths rejected, 4 real hosts kept); full suite 369 passed, 0 failed across 65 test binaries.

## 2026-12-04 - triage stops calling a Go binary's runtime imports "risky"

triage stops calling a Go binary's runtime imports "risky".
- The line read "api groups: dynamic resolution, memory allocation, threading (4 risky imports)" for go-hello.exe, a hello-world. Those four imports belong to the Go runtime; nothing in the file asks for them.
- The line now reads "(4 import(s) in those groups)", and when the compiler line says Go or Rust it adds " - these are the language runtime's imports, not code written for this task".
- Checked: go-hello.exe shows the runtime note; t64.exe (MSVC, not Go/Rust) keeps the plain line with no note; the domain count on go-hello is still the 6 from 183.
- Full suite: 368 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Go symbol names and file names are no longer listed as domains

Go symbol names and file names are no longer listed as domains.
- go-hello.exe reported 11 "domains", among them `reflect.value.int`, `syscall.errno.is` and `runtime-gdb.py`. The first two are Go symbol names (they pass the domain check because `.int`, `.is` are real TLDs), and the last is a file name (`.py` is Paraguay). triage counted all 11 as indicators.
- Two safe rejections now run before a candidate is stored as a domain: a token with both upper and lower case is identifier-shaped, not a host (host names are lower or all upper); and a token whose last label is a common file extension (py, exe, dll, js, txt, json, xml, html, so, md, rs, go, jar, log, ini, cfg, dat, bin, bat, sh, ps1, and similar) is a file name.
- go-hello.exe: 11 domains down to 6 (`eq.io`, `errors.is`, `map.group`, `reflect.flag.ro`, `runtime.link`, `runtime.work`). The remaining six are lowercase strings that are genuinely host-shaped, so they stay; separating them from Go package paths needs a different signal and is not in this build.
- Checked: t64.exe still reports no domains; a real host (`evil.example.com`) is still kept by the new test.
- Tests: assertions added for the mixed-case and file-extension cases; full suite 368 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Two claims that a harmless file did not support are gone

Two claims that a harmless file did not support are gone.

RC4 identity table needs a second signal. A 0..255 byte ramp is ordinary data (lookup tables, byte-order arrays), so the constant alone is not evidence of RC4 — t64.exe, a plain hello-world, carried the hint for exactly that reason. The hit is now shown only when the file also names RC4 ("rc4", "arc4") or imports the undocumented RC4 helpers SystemFunction032/033, and then the detail line says what corroborated it. t64.exe: crypto scan now reports nothing at all. go-hello.exe keeps the hit because a Go binary does contain the string "crypto/rc4", and the detail says so.

Go anomalies no longer read as tampering. "zero compile timestamp" said the timestamp "was wiped - some packers and privacy-conscious builders do this", and "COFF symbol table present" said the symbols "were not stripped - rare in release builds". Both are what the Go linker does on purpose (reproducible builds, its own symbol table). On a Go binary the details now say that; other PEs keep the original wording, and rustc gets its own line for the timestamp.

Checked: go-hello.exe shows the two Go-specific anomaly lines; t64.exe still reports no anomalies; mpress-real.exe and lookalike-locker.exe crypto output unchanged (lookalike-locker keeps AES/SHA-256/ChaCha20/base64).

Tests: 4 new assertions on the RC4 gate (bare ramp dropped, kept with an rc4 string, kept with the helper import, other algorithms untouched). Full suite 368 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Rule evidence now shows the text that matched

Rule evidence now shows the text that matched, not the rule's internal string id.
- `why` printed "matched: s1" / "matched: s2" for a rule hit, which tells a reader nothing and cannot be checked against the file. It now prints `s1 = "schtasks"` / `s2 = "/create"`, with a hit count when a string matched more than once (`x3`); hex patterns print their first bytes and regex patterns say "regex".
- Checked on reddit-plain.exe: the scheduled_task_cli hit reads `s1 = "schtasks"`, `s2 = "/create"`, and the file really does contain `cmd.exe /c schtasks /create /tn updater /tr %s` at offset 0xcaa, so the rule is right and the sample carries a planted persistence string. That was not visible before.
- Condition evaluation is untouched: it still uses the raw string ids, so rule logic and weights are the same.
- Full suite: 364 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Behavior tab: the packer / obfuscator marker check matched inside

Behavior tab: the packer / obfuscator marker check matched inside ordinary words.
- The marker list is matched as substrings, so "mpress" (the MPRESS packer name) hit inside the Go runtime symbol `traceCompressStackSize`. go-hello.exe, a plain Go hello-world, got a T1027.002 obfuscation finding with the evidence line "apress", which was not even the needle that matched.
- Needles are now matched as tokens: the character before a match and the character after it (when the needle ends in a letter or digit) must not be a letter. Digits are still allowed next to a needle because real markers carry versions (".MPRESS1", "VMProtect3").
- Checked: go-hello.exe no longer reports the marker finding. The two real MPRESS samples still do, with evidence "mpress" (t-mpress1.exe, mpress-real.exe). t64.exe, reddit-plain.exe, lookalike-locker.exe and t64-upx-official.exe are unchanged, and lookalike-locker.exe still reports the shadow-copy deletion strings.
- Tests: 5 new assertions on the boundary rule; full suite 364 passed, 0 failed across 65 test binaries.

## 2026-12-04 - Build fix: build 178 shipped a test target that did not compile

Build fix: build 178 shipped a test target that did not compile.
- 178 added a field to the opcode counter behind the Behavior tab and left `tests/crypto_behavior.rs` building that struct without it. The library tests passed in 178 because they do not build the integration test targets, so the error only appeared when the whole suite was compiled.
- Fixed by filling the new field, and by adding a second case that asserts cpuid without a hypervisor leaf is reported as feature detection, not as a VM probe.
- Full suite on this build: 363 passed, 0 failed across 62 test binaries.

## 2026-12-04 - Behavior tab: two findings about the Go runtime stopped claiming

Behavior tab: two findings about the Go runtime stopped claiming intent they cannot see.
- "CPUID hypervisor fingerprinting" fired on any cpuid in code. go-hello.exe got it for 2 cpuid sites, which in a Go binary are the runtime's CPU feature detection. The scan now records whether a hypervisor leaf (0x40000000 and up) is loaded into eax before the cpuid. With none, the finding is "CPUID feature detection (no hypervisor leaf)" and the explanation says plainly that it is not a VM check; with a hypervisor leaf the old wording and the leaf count stay.
- "timing checks" claimed it "measures elapsed time to spot emulators". rdtsc is also ordinary timing in the Go runtime, in profilers and in retry loops, so the explanation says both now; the evidence still lists the instruction count.
- Checked: go-hello.exe shows the reworded pair, t64.exe and vmprotect-like.exe are unchanged (no cpuid finding there, same anti-debug and timing entries).
- Tests: 149 library tests passed, 0 failed.

## 2026-12-04 - `packed` no longer disagrees with `packers` in silence

`packed` no longer disagrees with `packers` in silence.
- `don FILE packed` scores section heuristics only, so tests/fixtures/obsidium-like.exe printed "normal (0), no packing signals" while `don FILE packers` reported "Obsidium [protector, high confidence]" for the same file. Two commands, opposite impressions, nothing on screen to reconcile them.
- The packed verdict now ends with a `named detection:` line whenever a high-confidence named hit exists: "named detection: Obsidium [protector, high confidence]", "named detection: Themida / WinLicense (Oreans) [protector, high confidence]", "named detection: ASPack [packer, high confidence]".
- Checked: themida-like.exe, obsidium-like.exe and aspack-like.exe now show the line; t64-upx.exe and go-hello.exe show nothing extra, so it does not fire on files with no named hit. The JSON output of `packed` is unchanged (it stays the heuristic verdict); named hits are in `packers --json`.
- Tests: 149 library tests passed, 0 failed.

## 2026-12-04 - Docs only

Docs only.
- README's batch section showed sample JSON lines but never said what the fields are, and it predated build 175's `packer_hits`. It now explains that `packers` is the plain name list and `packer_hits` carries the same hits with `kind` and `confidence`, so a low-confidence guess is not read as confirmed.

## 2026-12-04 - Two false alarms removed

Two false alarms removed, and batch output now says how sure each packer hit is.
- `batch` JSON listed packer hits by name only, so a low or medium hit read like a confirmed one: go-hello.exe printed `packers: ["UPX (scrambled PackHeader)"]` next to `verdict: normal`. Each row now also carries `packer_hits: [{"name","kind","confidence"}]`; the plain `packers` list stays for compatibility.
- That hit was itself wrong. The scrambled-PackHeader heuristic accepted a destroyed-magic header it found by chance inside 2.4 MB of Go code ("method 7, 1311504 -> 50660613 bytes", a 38x expansion), and Don's own decoder then refused the file as "not UPX". The heuristic now also requires the file to look like a UPX target (a UPX section name, an empty-on-disk section, or a writable+executable one) and the claimed expansion to be plausible (at least 64 compressed bytes, at most 32x, at most 512 MB).
- go-hello.exe: hit gone, `packers: []`, verdict normal. t64-upx.exe: unchanged, `UPX`, high confidence. Every PE fixture was checked and go-hello.exe was the only file the scrambled path matched, so the gate removes exactly that one false positive.
- Also dropped a dead closure left over from the export-table walk.
- Tests: 149 library tests passed, 0 failed.

## 2026-12-04 - Packing verdict: compressed debug sections no longer count as

Packing verdict: compressed debug sections no longer count as packing evidence.
- `tests/fixtures/go-hello.exe` scored "likely packed (12)" entirely from the entropy of its `.zdebug_*` sections. Those are compressed DWARF and are expected to look random; the window already knew that (it never colours `.zdebug_*` sections) but the packing score did not.
- The score now skips `.zdebug_*` and `.debug_*` for both entropy rules. go-hello.exe goes from "likely packed (12)" to "normal (0), no packing signals"; t64-upx.exe keeps 28 for the same reasons as before, so real packing evidence is untouched.
- Batch output follows the same verdict (`verdict: normal`, score 0).
- Tests: 149 library tests passed, 0 failed.
- Still open: batch prints `packers: ["UPX (scrambled PackHeader)"]` for go-hello, because that JSON keeps only the packer name and drops the detector's "low" confidence. Verdict normal with a non-empty packers list and no confidence to explain it reads oddly; adding a confidence field is the next small job.

## 2026-12-04 - Exports: forwarded exports are kept

Exports: forwarded exports are kept, and a broken address table can no longer invent entries.
- The PE dependency drops export names it cannot resolve to a function address. A forwarded export ("KERNEL32.Sleep") is exactly that case, so it vanished from the list. The parser now also walks AddressOfNames / AddressOfNameOrdinals / AddressOfFunctions itself and uses that list when it recovers more names than the dependency does.
- Guarded so a malformed table cannot produce junk: all three tables must resolve inside a real section (a tiny RVA like 0x2 only resolves through the header fallback) and names must be printable and under 256 bytes. Without that guard `tests/fixtures/t-dll-exports.dll` produced a fake entry read out of the DOS header, which is worse than saying nothing.
- Checked: the three export fixtures behave exactly as in build 172 (valid DLL lists MyExport, malformed DLL keeps the "directory present but unparsable" note, plain exe prints `(0 exports)`). Two new unit tests cover a synthetic directory holding one real function and one forwarder, and the refusal of tables outside a section.
- Tests: 149 library tests passed, 0 failed.

## 2026-12-04 - Exports: a malformed export directory no longer reads as "this file

Exports: a malformed export directory no longer reads as "this file exports nothing".
- `tests/fixtures/t-dll-exports.dll` has an export directory whose address table is invalid (GNU objdump: "Invalid Export Address Table rva (0x2) or entry count (0x1)"), while its name table still lists MyExport and MyFwd. Don printed `(0 exports)` and the window printed "no export directory (normal for executables)", which was wrong on both counts.
- The parser now keeps the export directory RVA (0 when the file has none). When the directory is present but no entry parsed, the CLI prints `export directory present at RVA 0x... but no valid entries were recovered; the address table may be malformed`, and the Exports card in the Advanced tab shows the same line in warning colour.
- Checked: the malformed DLL shows the note (RVA 0x20400, in the CLI and on screen); a plain exe still prints only `(0 exports)`; a valid DLL still lists `MyExport` unchanged.

- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - Docs only, no code change

Docs only, no code change.
- The landing-page copy described custom-packer recovery as "follows the stub until it writes code and executes it", which reads as if Don executes the sample. Both places (the on-screen bullet and the FAQ answer) now say the stub's instructions are interpreted in Don's own emulator, and the code the stub generates runs there and nowhere else. Same facts, no wording that claims execution.
- Spot-checked the rest of the page against the product: "two binaries in one folder" matches the README, `don --help` lists 72 subcommands ("more than seventy" holds), the Views tab has 13 entries, and the `asar`, `py` and `elf` commands back the format table's archive, Python-bytecode and Linux rows.

## 2026-12-04 - Docs only, no code change

Docs only, no code change.
- The walkthrough script had the recorder look for a Carve panel in the Data tab. There is no carve tab: the carve result is the **Embedded payloads** card in the **Advanced** tab. Video 5 now shows Rules and Capa instead, and video 2 gained the carve beat in the tab where it actually lives.
- README's video table listed carve under the Data tab; it lists Rules and Capa now.
- Checked every sample the walkthrough names against `tests/fixtures/`: all ten exist (`t64-upx.exe`, `crypt-iatcall.exe`, `go-hello.exe`, `archive-mixed.zip`, `java-suspicious.jar`, `android-sample.apk`, `office-macro.docm`, `lookalike-locker.exe`, `lookalike-a.js`, `lookalike-dl.ps1`).

## 2026-12-04 - Docs only, no code change

Docs only, no code change.
- README described the four separate top-bar export buttons (IOC, STIX, YARA, Case) that build 168 moved into the **Export…** menu. Both places (the five-step tour and the top-bar reference) now describe the menu, including that **Recovered source** only appears when the file has recoverable source.
- Checked the landing-page claims against the binary: `don --help` lists 72 subcommands ("more than seventy" holds) and the Views tab has 13 entries ("13 Views" holds).
- Also captured all 32 tabs on this build and looked at each one: no text crossing a border, no stray controls.

## 2026-12-04 - GUI: the header now fits a narrow window instead of refusing to

GUI: the header now fits a narrow window instead of refusing to shrink.
- Case, YARA, STIX and IOC were four separate buttons in the top bar. They are one "Export…" menu now, together with "Recovered source" (that entry only appears when the file has recoverable source). Nothing was removed, every entry does what its button did.
- With those four gone the right-hand cluster needs about 940 px instead of 1130, so the minimum window size drops from 1360x700 to 1180x700. The tab-bar shortcut hints stay visible down to 1100 px.
- Checked on screen at 1280x720 and 1180x700 with the rules pill showing: no overlap, the file name truncates instead of colliding. Menu opens with all four entries.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI: the header broke when the window was dragged narrow

GUI: the header broke when the window was dragged narrow.
- The file name overlapped the score pills once the window went below about 1300 px, because the right-hand button cluster (Open File, Recent, Folder, Triage, Case, YARA, STIX, IOC, Export report, score pills) is a fixed width and the file field was squeezed into it. The window now declares a minimum size of 1360x700, so it cannot be resized into the overlapping state, and the two shortcut hints in the tab bar hide below 1240 px as a fallback.
- Checked on screen at 1360x840, 1366x768 and 1280x720: clean at 1360 and above, collides at 1280 when the rules pill is present, which is why the floor is 1360 and not smaller.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI: the last two tabs had controls sitting straight on the page

GUI: the last two tabs had controls sitting straight on the page background.
- VirusTotal: the `sha256 ...` line and the relations checkbox with the "look up by hash" button were loose on the background. They are one card ("Look up") now.
- Dynamic: the `mode: static  no server set` row was loose. It is a card ("Server") now, and the consent checkbox with "Upload and analyze on CAPE" and the task-id row moved into a second card ("Upload and collect").
- Checked on screen: both tabs, plus the Packers unpack button clicked end to end on a UPX sample (`38640 -> 133271 bytes`, both checksums OK, rebuilt PE parses cleanly).
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI: last two tabs on screen, one empty state fixed

GUI: last two tabs on screen, one empty state fixed.
- Capa tab: the "run the rule set..." empty state sat bare on the page background while every other tab shows its empty states in a card; it is a card now.
- Tabs now verified on screen with no text crossing a border and no stray elements: Overview, Packers, Functions, Pseudo, Strings, Sandbox, Settings, Imports, Resources, Compiler, Network, APIs, MITRE, Crypto, Behavior, Anomalies, Hex, Advanced, Rules, Capa, Diff, Live, Memory, Dynamic, VM hand-off, VirusTotal, CLI.
- `docs/WALKTHROUGH.md`: added a note not to record the Live tab, because it lists the real connections of the recording machine.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI consistency: one card header style everywhere

GUI consistency: one card header style everywhere.
- Cards mixed two header styles: the accent-bar `heading` in some tabs and the icon plus title `card_title` in others, so the same kind of card looked different depending on the tab. `heading` now draws a plain bold title when it is used inside a card and keeps the accent bar only for page-level section headers. One change covers all 49 call sites.
- Checked on screen: Packers (sub section analysis, Detect It Easy database, decode-key candidates, unpack), Interesting APIs (Common capability), and the page-level headers in Settings and Sandbox still show their accent bar.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - Fixed: the emulator trace switches were dead in builds 157 to 162

Fixed: the emulator trace switches were dead in builds 157 to 162.
- Moving the environment reads out of `src/emu.rs` (to satisfy `tests/emu_isolation.rs`) left `DON_EMU_TRACE` and `DON_EMU_TRACE_FROM` doing nothing: the caller never passed them in. Both switches work again, wired through `Emu::with_trace` from `src/unpack.rs`.
- Verified on the real UPX sample: `DON_EMU_TRACE_FROM=0x140022760` again captures from that address, with the same entry state recorded at build 156 (rsi = 0x140019000, rdi = 0x140001000), and `DON_EMU_TRACE=1` prints the register line at the stop (rax = 0x13ff33660, rdi = 0x1400107a7).
- Fixture battery unchanged after the isolation work: crypt-iatcall 0x140002000 with 4 imports in 2 modules, crypt-callret 0x140002000 with 3 in 1, crypt-selfmod 0x140001022 with 1 in 1, crypt-aesctr recovers 2048 bytes.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI sweep after the wrapping fix: three small layout inconsistencies

GUI sweep after the wrapping fix: three small layout inconsistencies.
- Overview, Top MITRE Techniques: the technique name now uses whatever room is left after the id and the score, so "T1027 Obfuscated Files or Information" reads in full instead of "T1027: Obfuscated Files or In...".
- Functions tab: the "Export all functions..." button and its progress message moved into a card, so they sit on the same surface as every other control instead of floating on the page background above the two cards.
- Buttons that start with a play glyph ("run", "emulate", "compare") had the triangle touching the word; they now have a space between glyph and label.
- Checked on screen this pass: Overview, Packers, Functions, Strings, Sandbox, Settings, Imports, Resources, Compiler, Network. No text left running past a card border in any of them.
- Tests: 147 library tests passed, 0 failed.

## 2026-12-04 - GUI: long data lines stay inside their card, and the verdict

GUI: long data lines stay inside their card, and the verdict headline fits.
- Root cause of the overflow: a plain egui label in a vertical layout allocates the whole available strip and paints at that width, so setting the wrap width on the layout job changed the line breaks but not where the text could paint. The wrapping helper now lays the galley out at the card's content width, paints it, and allocates only the width the text needs.
- Effect on the real UPX sample: the Detect It Easy signature and hex evidence lines wrap and stop inside the card border, and a short line in a horizontal row ("0x1400227a7 xor eax, 0xffffffff in-loop") no longer pushes the next widget off the edge.
- The verdict headline shrinks to fit its card, so "ENCRYPTED / NOT STATICALLY RESOLVABLE" no longer runs under the next column and the 28/100 score is visible again.
- Scroll bars are solid, so they take their own width instead of painting over the right column; the tab area has a right gutter for them.

Emulator isolation restored.
- `tests/emu_isolation.rs` failed after builds 153 and 156: the two trace switches read `std::env::var` from inside `src/emu.rs`, which that test forbids. The caller (`src/unpack.rs`) now reads `DON_EMU_TRACE` and `DON_EMU_TRACE_FROM` and passes a bool plus an optional address into `Emu::with_trace`, so the emulation layer touches no host service. Behaviour from the command line is unchanged.
- Tests: 147 library tests passed, 0 failed. Full cross-suite run reached 253 passed, 0 failed before a local command timeout cut it short; the full suite was 268 passed, 0 failed at build 157.

Docs for v1.
- `docs/WALKTHROUGH.md`: shooting script for all 13 videos - capture setup, per-video files, click order, narration beats, and the claims to avoid.
- `docs/LANDING.md`: project page copy - headline, three product lines, format table, safety table, FAQ.
- `DON_GUI_DEBUG_WRAP=1` prints any wrapped line whose laid-out width exceeds its box, for future layout work.

## 2026-12-04 - `DON_EMU_TRACE_FROM=0xADDR`: capture the first 256 steps from an

`DON_EMU_TRACE_FROM=0xADDR`: capture the first 256 steps from an address.
- The trailing ring is right when the stop is the interesting moment, and wrong when the divergence happens early in a long run. With the new variable the trace starts recording at that address and keeps the first 256 steps from there.
- Used on the UPX sample: the decompressor's inner routine at 0x140022760 starts correctly (rsi = 0x140019000 source, rdi = 0x140001000 destination, rbx as the bit buffer shifting 1 bits in, rdx picking up the source bytes 0xff, 0x85, 0xc9, 0x75, 0x6d), so the divergence happens later than the routine entry - the next step is to compare a few hundred decoded offsets against a reference decode of the same UPX file.
- Tests: 147 passed, 0 failed.

## 2026-12-04 - Interpreter check: `adc` verified

Interpreter check: `adc` verified, so the UPX lead is elsewhere.
- New test `emu::tests::adc_adds_the_carry_flag`: `adc ecx,ecx` with and without the carry flag, plus the 0x80000000 + 0x80000000 + 1 wrap case. All three pass, so the emulator's `adc` (which UPX's decompressor uses as a shift) is correct and is not the reason `t64-upx.exe` stops early.
- That leaves the bit-offset reader around 0x140022760-0x1400227a7 as the place to look next; `DON_EMU_TRACE=1` now prints registers per step, which is what the next session needs.
- Tests: 147 passed, 0 failed.

## 2026-12-04 - `DON_EMU_TRACE=1` now shows registers per step

`DON_EMU_TRACE=1` now shows registers per step, not just addresses.
- Each of the last 40 executed addresses prints rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, so a wrong pointer can be traced to the instruction that produced it.
- It already earned its keep on the real UPX sample: `t64-upx.exe --emu` stops at 0x140022729 `mov dl,[rax]` with rax = rdi + rbp = 0x13ff33660. The per-step trace shows rbp comes from 0x1400227ac `movsxd rbp,eax` right after 0x1400227a7 `xor eax,0xffffffff`, and the value being negated there is 0xdd146. With the destination at 0x1400107a7 and the packed data (UPX1) at 0x1400226f0, that offset should be about 0x11f49, so the bit-offset accumulator upstream is wrong - the next step is a longer trace around 0x140022760-0x1400227a7.
- Tests: 146 passed, 0 failed.

## 2026-12-04 - Debugging aid for the interpreter: `DON_EMU_TRACE=1`

Debugging aid for the interpreter: `DON_EMU_TRACE=1`.
- Setting the environment variable makes `unpack --emu` print the last 40 executed addresses and the register state (rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp) when the run stops. It is off by default and changes nothing else.
- Used it on a real UPX sample and got a concrete lead: `t64-upx.exe --emu` stops after 898,476 steps at `mov dl,[rax]` (0x140022729) reading 0x13ff33660, which is image base - 0xcc9a0. At that point rdi=0x1400107a7 (inside the image), rbp=0xfffffffffff22eb9, so rax = rdi + rbp lands below the image. The stub's compressed-data pointer arithmetic is where to look next; the named UPX path is unaffected and still unpacks that sample natively.
- Tests: 146 passed, 0 failed.

## 2026-12-04 - `unpack --emu --json`: the emulator-assisted run as data

`unpack --emu --json`: the emulator-assisted run as data.
- `unpack_emu` kept its signature for the GUI and the plain CLI; the work moved into `unpack_emu_facts`, which fills an `UnpackFacts` struct (file, output path and bytes, steps, stop reason, OEP va/rva/shape, write-then-execute events, rebuilt image path/size/entry/parses, imports modules+functions with a note, recovered files with their origin, inner layer lines).
- `don FILE unpack --emu --json` prints: `file`, `output`, `steps`, `stop_reason`, `oep` (hex strings), `write_then_execute_events`, `rebuilt`, `imports`, `imports_note`, `recovered`, `inner_layers`, and `report` (the full human text as the last field, so nothing is lost). Without `--json` the printed text is unchanged - checked against the README Appendix B transcript.
- Measured: `crypt-iatcall.exe --json` -> oep 0x140002000 / rva 0x2000, 985 steps, rebuilt 6144 bytes entry 0x2000 headers_parse true, imports 2 modules / 4 functions. `crypt-xor2alloc.exe --json` -> oep 0x5000400, recovered [3584 from the stub, 2048 from layer 1], 3 inner layer lines.
- Tests: 146 passed, 0 failed, including `unpack::facts_tests::facts_match_the_text_report_for_a_custom_packer`.

## 2026-12-04 - Custom packers: a second layer is written as its own file too

Custom packers: a second layer is written as its own file too.
- A stub that decrypts twice keeps layer 2 inside layer 1, so only layer 1 used to be written out. Each written image is now searched again and its inner image written as the next file, up to six files. The line names where each came from: "wrote <path>.recovered2.exe (2048 bytes, from layer 1)".
- Measured: `crypt-xor2alloc.exe` writes recovered1.exe (3584 bytes, from the stub) and recovered2.exe (2048 bytes, from layer 1), matching the existing report lines "recovered layer 1: PE image at dump offset 0x0 (3584 bytes...)" and "recovered layer 2: PE image at dump offset 0x600 (2048 bytes...)". `crypt-aesctr.exe` still writes one file (2048 bytes).
- Tests: 145 passed, 0 failed.

## 2026-12-04 - Custom packers: the rebuilt image never duplicates a section name

Custom packers: the rebuilt image never duplicates a section name.
- A stub may already carry an `.idata` of its own (the `crypt-iatcall.exe` fixture does). The rebuilt file used to get a second section with that same name, which confuses every tool that reads the file. The new section is now `.idata` when that name is free, otherwise `.idat2`, then `.idat3`.
- Verified with GNU objdump on the rebuilt `crypt-iatcall.exe`: sections are `.text`, `.data`, `.idata` (the stub's own), `.idat2` (ours), and both parsers still read the import directory: kernel32.dll (GetProcAddress, LoadLibraryA, VirtualAlloc) and wininet.dll (InternetOpenA).
- Tests: 145 passed, 0 failed.

## 2026-12-04 - Custom packers: the recovered payload is written out as a file

Custom packers: the recovered payload is written out as a file.
- After the dump, every complete PE image the stub produced - inside the loaded image or inside a buffer it allocated - is written next to the original as `<name>.recovered1.exe`, `2`, `3` (up to four), with the line "wrote <path> (N bytes) - the payload the stub produced, structurally valid and re-parsed, never run". Describing a dropped payload is less useful than handing it over as a file; writing it is still not running it.
- Measured: `crypt-aesctr.exe` writes `crypt-aesctr.exe.recovered1.exe` (2048 bytes, allocated region 0x5000000) and `crypt-xor1.exe` writes its own 2048-byte payload from the dump; both open with `don info` as x86-64 EXE, Windows Console.
- `.gitignore` now covers the outputs the tool writes next to a sample: `*.unpacked`, `*.unpacked.bin`, `*.rebuilt.exe`, `*.recovered*.exe`.
- Tests: 145 passed, 0 failed.

## 2026-12-04 - Custom packers: allocated-memory payloads are reported as called or

Custom packers: allocated-memory payloads are reported as called or jumped to, and a fourth fixture covers the call case.
- New fixture `crypt-alloccall.exe` (generator `mkalloccall.py`): the stub calls `VirtualAlloc`, decrypts six bytes into the returned buffer, calls that buffer, and returns. OEP is 0x5000000 in the allocated page, 59 steps, clean exit.
- The allocated-region line used to say "jump into memory the stub allocated itself" even when the stub called the buffer and came back. It now reads "the stub called code it wrote into memory it allocated itself (0x5000000, 4096 bytes written) and got control back" when `returned_after_oep` is set; `aesctr.exe` and `rc4.exe`, which jump and never return, keep the old wording.
- On this fixture there is no PE to rebuild, and the report says so in plain words: "no complete PE image was recovered from the dump: the stub decrypted data the emulator cannot rebuild (partial decryption, or the payload is not a PE). The encrypted verdict stands." - correct, the payload is six bytes of code.
- Tests: 145 passed, 0 failed, including `unpack::alloccall_tests::allocated_region_called_and_returned_is_reported_as_a_call` (asserts OEP 0x5000000, `returned_after_oep`, and the buffer present in the dump).
- README 6.5a documents both wordings.

## 2026-12-04 - Custom packers: the rebuilt image also fills in the IAT data

Custom packers: the rebuilt image also fills in the IAT data directory.
- Data directory entry 12 (Import Address Table) was zero in the rebuilt file. It now points at the first module's thunk array, and NumberOfRvaAndSizes is raised to 16 when it was smaller. The loader does not need it, but a zero IAT directory makes the file look odd to other tools.
- Verified with GNU objdump on the rebuilt `crypt-iatcall.exe`: "Entry c 000000000000405c 00000020 Import Address Table Directory" alongside the import directory at 0x4000.
- Tests: 144 passed, 0 failed.

## 2026-12-04 - Custom packers: the import rebuild says why it could not run,

Custom packers: the import rebuild says why it could not run, instead of blaming the payload.
- `rebuild_iat` returned `Option`, so "no stubs were referenced" and "there was no room for one more section header" produced the same line in the report. It now returns `IatOutcome::{Built(modules, functions), NoStubs, NoRoom}`, and the report distinguishes them: a full header block prints "imports could not be rebuilt: the header block has no room for one more section header, so the rebuilt file still parses but its IAT slots still hold the interpreter's fake addresses".
- Test `unpack::iat_room_tests::no_room_in_the_header_block_is_reported_as_such` drives the room check directly (header_len equal to the section table offset) and asserts `NoRoom`, then that the same call with a normal header block builds.
- Tests: 144 passed, 0 failed. Fixture output unchanged: selfmod 1/1, iatcall 4/2, callret 3/1 (functions/modules).

## 2026-12-04 - Custom packers: the report tells a call apart from a jump

Custom packers: the report tells a call apart from a jump, and a third OEP shape is covered.
- New fixture `crypt-callret.exe` (generator `mkcallret.py`): the stub decrypts a payload into `.data` and `call`s it instead of jumping; the payload calls `VirtualAlloc` and returns; the stub then returns and the run ends cleanly.
- `EmuReport` now carries `returned_after_oep`, set when execution re-enters the entry point's own section after an OEP that landed outside it. The OEP line uses it: "the stub called the recovered code in .data instead of jumping to it: control came back and the stub finished cleanly (entry was in .text)".
- First attempt at this used the stop reason ("returned from entry point"), which is true for every stub that ends with `ret`, including ones that jump; it mislabelled `crypt-iatcall.exe` and `crypt-selfmod.exe`. Caught by running all three fixtures before shipping, replaced with the section-re-entry signal.
- Measured: `crypt-callret` OEP 0x140002000, 239 steps, clean exit, rebuilt 6144 bytes, 3 imports in 1 module. `crypt-iatcall` and `crypt-selfmod` keep their earlier wording and numbers.
- Tests: 143 passed, 0 failed, including `unpack::callret_tests::rebuild_handles_a_called_payload_that_returns`.

## 2026-12-04 - GUI: the emulator-assisted unpack is reachable on files with no

GUI: the emulator-assisted unpack is reachable on files with no packer signature.
- The Unpack block in the Packers tab was only drawn when a packer or protector signature matched, so a custom stub - the case the emulator path exists for - had no button at all. The block is always drawn now, and when nothing matched the text says the absence of a signature does not mean the file is unpacked.
- The two buttons carried emoji the bundled font does not have and rendered as empty boxes; they are plain text now. The result label is monospace 11.5 pt instead of a 12 pt proportional blob.
- Measured: driven under Xvfb on `crypt-iatcall.exe`, the panel shows the same lines as `don unpack --emu` in the terminal (OEP 0x140002000, section hop, 2 write-then-execute events, rebuilt 6144 bytes with 4 imports in 2 modules).
- Tests: 142 passed, 0 failed.
- Cosmetic, open: the space between the buttons and the first output line is tight.

## v1 (build 141, 2026-12-04; includes everything from 139 and 140)

Custom packers: the OEP is now the byte the stub produced, and the rebuilt file carries real imports.
- OEP precision: memory records the exact byte ranges the program writes (merged, capped at 256 ranges) instead of only marking 4 KB pages dirty. The original entry point is the first executed byte inside a written range, and that hit overrides the earlier dirty-page guess. The page guess stays only as a fallback for a stub that never executes a byte it wrote.
- New fixture `crypt-iatcall.exe` (`tests/fixtures/`, generator `mkcall.py`): a stub that XOR-decrypts a payload into `.data`, jumps there (the return-outside-the-packed-sections shape), and the payload calls `VirtualAlloc`, `LoadLibraryA("wininet.dll")` and `GetProcAddress("InternetOpenA")`, keeping the returned pointer in a data slot.
- Import rebuild: the rebuilt image gets an `.idata` section - descriptors, import name table, IAT, hint/name strings - built from the stub addresses the unpacked code actually references, and every used slot is repointed at its thunk. `GetProcAddress` stubs now carry the module name of the handle they came from (`LoadLibraryA` / `GetModuleHandle` handles are tracked), so a dynamically resolved function lands under the right DLL instead of "dynamic".
- Measured, same command on all seven fixtures: `crypt-selfmod.exe` OEP 0x140001022 (was 0x100f), 19 steps, clean exit, rebuilt 6144 bytes with 1 import in 1 module; `crypt-iatcall.exe` OEP 0x140002000, 985 steps, clean exit, rebuilt 6144 bytes with 4 imports in 2 modules (`kernel32.dll`: GetProcAddress, LoadLibraryA, VirtualAlloc; `wininet.dll`: InternetOpenA), verified with `don info` and with GNU `objdump -p` on the rebuilt file; `aesctr`, `aesctr-inplace`, `xor1`, `rc4`, `xor2alloc` unchanged.
- Two fixture bugs found on the way, both fixed: `crypt-selfmod.exe` set `rax` to the address of its own `jmp rax`, so it looped there and never reached the decrypted bytes; and the slot scan first stepped 8 bytes at a time, which missed the unaligned slot `crypt-iatcall.exe` writes. The scan is byte by byte now.
- Tests: 142 passed, 0 failed, including a new `unpack::tests::rebuild_adds_an_import_directory_for_the_stubs_the_payload_called`.
- README: section 6.5a describes the byte-accurate OEP, the rebuild step and the import rebuild, and the `--emu` help text says the same thing as the code does.

## 2026-12-03 - Custom packers: a memory image with no PE header of its own is

Custom packers: a memory image with no PE header of its own is rebuilt into a readable file.
- New `rebuild_from_dump`: takes the memory image the emulator produced, keeps the headers from the start of it, maps every section's bytes to a fresh raw pointer, rewrites the section table, sets the entry point to the OEP, and writes `<file>.rebuilt.exe`. The import directory is left where it is in memory because the stub already resolved it, so the descriptors still point at valid RVAs. Then the rebuilt file is parsed and run through the decoder, the rules and capa.
- New fixture `crypt-selfmod.exe` (`tests/fixtures/`): a stub that XOR-decrypts a three-byte code blob in place inside `.text` and jumps to it - the self-modifying pattern, with no PE image anywhere in the file.
- Measured: `unpack --emu` on it reports "OEP heuristic: decrypted in place and jumped back into the same section (.text)", rebuilds a 5632-byte file whose headers parse, and the rebuilt file opens with `don info` (x86-64, EXE, Windows Console). Re-analysis of it: decode nothing further, rules no match, capa 3 of 620. 2 s.
- Fixed a contradiction the rebuild exposed: after a successful rebuild the tool still printed "no complete PE image was recovered from the dump ... the encrypted verdict stands".
- Known limit, and it matters: the OEP is taken at the first execution of a page the program wrote. For in-place decryption that page is the decryptor's own code, so on `crypt-selfmod.exe` the recorded OEP is RVA 0x100f (inside the stub) rather than 0x1022 where the decrypted blob actually sits. The rebuilt file is readable and valid, but its entry point is the decryptor, not the payload. Next: record every write-then-execute transition and prefer the last one, or the first one that lands outside the region that was written.

## 2026-12-03 - Emulator-assisted unpack now says which OEP pattern it matched

Emulator-assisted unpack now says which OEP pattern it matched, and where.
- Three named patterns: a jump into memory the stub allocated itself (with the address and how many bytes it wrote there), a section hop (entry point was in X, execution continued in Y), and decrypt-in-place that jumps back into the same section. Plus the number of write-then-execute events the run saw.
- Measured: `aesctr.exe` and `rc4.exe` -> "jump into memory the stub allocated itself (0x5000000, 4096 bytes written)", 1 event. `xor1.exe` -> "section hop: entry point was in .text, execution continued in .data". `aesctr-inplace.exe` -> same section hop into `.data`, recovered image at dump offset 0x6510.
- Fixed while doing it: the "is the OEP inside the image" test used the declared SizeOfImage, so a stub that decrypts into a section past it was reported as outside the image. It uses the real section extents now.
- Not yet covered: a fixture where the payload decrypts into the *same* section as the entry point and jumps back inside it (the third pattern is implemented but unproven), a header/import rebuild for a dump that has no PE header of its own, and detection of section hopping by the stub rather than by the OEP address alone.

## 2026-12-03 - Emulator-assisted unpack now re-analyses what the stub produced,

Emulator-assisted unpack now re-analyses what the stub produced, with the whole engine.
- After the dump and the recovered image, `unpack --emu` runs the automatic decoder, the built-in rules and the capa rule set over the recovered bytes, and prints one line per stage. Before this the recovered image was only checked for strings and indicators.
- Measured on the fixtures: `aesctr.exe` (decrypt into an allocated region, jump there) -> recovered PE image 2048 bytes at dump offset 0x0, decode: nothing further, rules: no match, capa: 3 of 620 rules (trap flag check, DES, RC6), 0.5 s. `xor1.exe` (decrypt in place) -> recovered at dump offset 0x2000, same three capa rules. `rc4.exe` -> recovered at 0x0. `xor2alloc.exe` -> two layers (3584 bytes then 2048 bytes at 0x600).
- Capa needs its rules folder: from a build outside the repo (`CARGO_TARGET_DIR` elsewhere) the exe-relative search misses `rules/capa`, and the line says so instead of pretending. In a normal checkout it resolves.
- Note on the existing OEP detection: it is still "wrote memory, then executed it". The fixture set covers a jump into a freshly allocated region and a decrypt-in-place jump back into `.text`, but the report does not yet say which heuristic fired, and section hopping is not detected. Next.

## 2026-12-03 - The theme now saves, and the GUI can decode payloads

The theme now saves, and the GUI can decode payloads.
- Fixed the bug reported on Tuts 4 You ("the theme type doesn't save in the config file"). The theme lived in a process-wide flag and was never written anywhere. It is now a `theme = "dark"` / `theme = "light"` line in the config file: the Settings toggle writes it, the app reads it at start, and `DON_THEME` still overrides it for a single run. Saving the external-tool paths keeps whatever theme is on screen instead of resetting it.
- Verified the way it was reported: started with no config file, switched to Light, closed, checked the file (`theme = "light"`), reopened - the window came back light. Checked that the recent-files list was already persisted; it was.
- New GUI tab under Structure, "Decode": runs the same engine as `don FILE decode` on demand in a background thread and shows the region, every layer with method and key and sizes and confidence, the recovered artifact (kind, size, indicators) and the "nothing was executed" line, with a button to save the recovered bytes. On `aesctr.exe` it reports "aes-128-ctr counter=0 key 000102...0f, 2288 -> 2288 bytes", PE image 2288 bytes, with `http://c2.evil.tech/gate.php`.
- Known rough edge: the same decode takes about 4 s from the command line and up to the full 20 s budget from the GUI on the same file. Worth a look next; the result is the same.

## 2026-12-03 - Documentation and help text

Documentation and help text.
- `don --help` had the wrong description on `decode`: the line still began with the YARA rules text, because the rules doc comment had been left on top of it. It now describes what the command actually does: compression, base64/hex, single-byte and repeating-key XOR (including a repeating key under a single-byte one), RC4, AES-128/192/256 in ECB/CBC/CTR, ChaCha20 and TEA/XTEA/XXTEA, bounded in time and depth, nothing executed.
- README: new section 6.5b for `decode` - the schemes it tries, where the keys come from, a real output block from the AES-128-CTR fixture, what `--json` and `--out` give, and the two honest limits (a recovered image is structurally valid and re-parsed, never run; a key that is not in the file cannot be recovered).
- README: the Data tab now lists the Capa tab and explains what it shows.

## 2026-12-03 - GUI: Capa tab

GUI: Capa tab.
- New tab under Data, next to Rules, that runs the vendored capa rule set (620 rules) over the open file in a background thread and lists what matched: rule name, namespace / scope, description, and the MBC behaviours. A filter box narrows the list, a folder picker runs a different rule set, and the summary line says how many matched, how many were loaded and how many were skipped.
- Checked on screen: `reddit-plain.exe` gives "4 rule(s) matched out of 620 loaded, 89 skipped" with the debug-detection, HTTP user-agent and DES/RC6 rules; the empty state says to open a Windows program first and the run button stays disabled until one is.
- `DON_TAB=capa` opens the app on the tab, and the command palette accepts "capa".

## 2026-12-03 - Decoder, seventh pass: the layered case

Decoder, seventh pass: the layered case - a repeating-key XOR under a single-byte XOR, over a compressed stream.
- New attempt: for every key the file carries, XOR the payload with it, then look for the zlib header the way a crypter gives it away. The single-byte XOR stacked on top is derived instead of guessed: the first byte has to become 0x78 and the second one of the three zlib flags, so the byte falls out of two bytes of known plaintext. Then inflate and score.
- `reddit-enc-two.exe` now decodes: "xor (repeating key 8 bytes) + xor 0x5a + compressed stream, key 1337ab0f77e14299", 512 -> 2048 bytes, recovered PE image, 0.5 s. That is the two-pass scheme the Reddit reviewer described, and it was the case this decoder could not do.
- Key windows for repeating XOR now cover the whole file at byte granularity (stepped up on big files, capped at 4000 per length) instead of the first 8 KiB at 4-byte steps, because a stub can keep its key in any section. All-zero keys are skipped.
- Fixture `reddit-enc-two.exe` was also wrong: the key it used was not in the file at all, so no decoder could have recovered it. The generator now stores it in `.rdata`, the way a stub would.
- Fixtures after the change: reddit-enc-two 0.5 s, reddit-enc 0.6 s, reddit-enc-key/len 0.6 s, reddit-plain 1.0 s (correctly nothing), aescbc 4.1 s, aesctr 4.3 s, tea 3.9 s, xtea 4.0 s, xxtea 4.1 s, rc4 3.4 s.

## 2026-12-03 - Decoder, sixth pass: the region tie-break now works, so every

Decoder, sixth pass: the region tie-break now works, so every fixture reports the right region and method.
- The clean-start test was wrong twice. It used `stream_offset()`, which looks for a compression magic anywhere in the buffer, so a block of ciphertext counted as a clean start; and it used `looks_like_pe()`, which finds a PE that starts up to 64 bytes in, so a decode that began one block early also counted. It now requires the PE at offset 0, or one of the exact compression/archive signatures at offset 0.
- Result: `aescbc.exe` now reports "section .data +0x510, aes-128-cbc iv=16 bytes before the payload, key 000102...0f" instead of the wrong "+0x500, iv=0". `tea.exe`, `xtea.exe`, `aesctr.exe` and `xxtea.exe` all report `+0x510` now too, instead of a region 16 bytes early that still recovered the PE at offset 16.
- Fixture timings: aescbc 4.1 s, aesctr 4.3 s, tea 3.9 s, xtea 4.0 s, xxtea 4.1 s, rc4 3.4 s, reddit-enc 0.3 s (2 layers, xor 0x5a then zlib), reddit-plain 0.4 s and correctly reports nothing to decode.
- `DON_DECODE_DEBUG=1` now also prints, per candidate region, the score, whether the output starts clean and its first four bytes. It is how the above was found.
- Still missing: two-layer chains over compressed data with a long second key (`reddit-enc-two.exe`).

## 2026-12-03 - Decoder, fifth pass: the IV in front of the payload, and a

Decoder, fifth pass: the IV in front of the payload, and a tie-break for overlapping regions.
- AES-CBC now tries the 16 bytes that sit immediately before a region as the IV, not just a zero IV. A crypter normally stores the IV there, and without it a CBC payload never decodes.
- When two regions decode to the same payload, the one whose output starts exactly at a PE or compression header wins over one that started 16 bytes early and has a block of garbage in front.
- New fixture `aescbc.exe` (AES-128-CBC, random IV stored at `.data +0x500`, ciphertext at `+0x510`, key bytes `00..0f`, generator `mkcbc.py`). It decodes to a PE image in 4.1 s.
- Fixture timings after the change: aesctr.exe 4.3 s, tea.exe 4.0 s, xtea.exe 4.0 s, xxtea.exe 4.1 s, aescbc.exe 4.1 s, rc4.exe 3.4 s, reddit-enc.exe 0.3 s (2 layers).
- Known cosmetic issue: on `aescbc.exe` the report names `section .data +0x500` with `iv=0` instead of `+0x510` with the stored IV. The payload is correct either way (decrypting from the IV byte still puts the PE 16 bytes in), but the label is wrong and the tie-break above should have preferred the clean region. Debug output shows both regions producing a 120-score attempt, so the comparison is not firing; next.
- Still missing: two-layer chains over compressed data with a long second key (`reddit-enc-two.exe`).

## 2026-12-03 - Decoder, fourth pass: XXTEA,

Decoder, fourth pass: XXTEA, and the cipher tests now actually pass.
- XXTEA works. It keeps the plaintext length in the last 32-bit word, so trailing zero padding from the section has to come off before decrypting or every block is misaligned; that trim is in now. On `xxtea.exe` (2048-byte payload, key bytes `00..0f`, ciphertext at `.data +0x510`): "xxtea key 000102...0f", 2288 -> 2048 bytes, recovered PE image, 3.8 s.
- Four cipher unit tests pass (`cargo test --release autodecode`): NIST SP 800-38A CTR-AES128, RC4 "Key"/"Plaintext", TEA's published zero-key vector, XTEA against the reference `encipher()` (32 rounds, key 00..0f), and a 24-byte XXTEA vector. The earlier TEA/XTEA test was wrong in two places, not the code: the block was written big-endian where the algorithm works on little-endian words, and the key words were parsed in the wrong byte order.
- Timings on this machine: aesctr.exe 4.0 s, tea.exe 3.7 s, xtea.exe 3.7 s, xxtea.exe 3.8 s, rc4.exe 3.5 s, reddit-enc.exe 0.3 s, reddit-plain.exe 0.4 s (correctly reports nothing to decode).
- Fixtures ship in `tests/fixtures/`: `tea.exe`, `xtea.exe`, `xxtea.exe` and the generator `mktea.py`. The generator's XXTEA had the same byte-order and word-role bugs as the test; fixed and checked by decrypting the fixture in plain Python back to `MZ`.
- Still missing: two-layer chains over compressed data with a long second key (`reddit-enc-two.exe`), and the IV taken from the 16 bytes in front of a region (we try zero IV and counter 0/1 only).

## 2026-12-03 - Decoder, third pass: real block and stream ciphers

Decoder, third pass: real block and stream ciphers.
- AES-128/192/256 in ECB, CBC (zero IV) and CTR (counter 0 and 1), plus ChaCha20 with a zero nonce and with the nonce taken from the key. RustCrypto crates (`aes`, `cbc`, `ctr`, `chacha20`).
- TEA, XTEA and XXTEA with 16-byte keys, capped at 400 keys per region so they cannot eat the whole budget.
- The CTR routine returned an empty buffer for anything shorter than 32 bytes, so a short payload could never decode; it now works from 16 bytes. The key window list now covers 16/24/32-byte keys first, so long keys actually get tried. Region starts inside a section are tried at 0x500, 0x510, 0x520, 0x600, 0x700, 0x800 and 0x1000, and the "is this section encoded" test looks for any dense 1 KiB window instead of judging the whole section (a stub's data plus a payload can average out).
- One 20 s budget for the whole file. Each region used to get its own, which multiplied into a two-minute hang on files with several sections.
- Unit tests: NIST SP 800-38A CTR-AES128 vector, RC4 "Key"/"Plaintext", and the published all-zero TEA and XTEA vectors.
- Known-plaintext XOR results used to be scored a flat 120 and an all-zero derived key was accepted, so an identity "xor 0x00" could beat a real cipher on a tie. Both fixed: a zero key is rejected, and the result is scored like any other attempt.
- Verified by running it: `aesctr.exe` (AES-128-CTR, counter 0, key `000102...0f`, payload at `.data +0x510`) gives "recovered: PE image (2288 bytes)" with `http://c2.evil.tech/gate.php` in 4.0 s. `tea.exe` and `xtea.exe` give "tea/xtea ecb key 000102...0f" and a PE image in 4.1 s / 3.7 s. `rc4.exe` 3.5 s, `reddit-enc.exe` 0.3 s, `reddit-plain.exe` correctly reports nothing to decode.
- `xxtea.exe` (same payload, XXTEA) is still not decoded: the region is found but no attempt scores. Next.
- Still missing: two-layer chains over compressed data with a long second key (`reddit-enc-two.exe`), IV taken from the bytes in front of a region.

## 2026-12-03 - Decoder, second pass:

Decoder, second pass:
- RC4 is now actually reachable. The key list was capped so the longer key windows never got tried; each length now gets its own budget. On the RC4 crypter fixture (`rc4.exe`), the payload starts 0x200 into `.data` behind the stub's 16-byte key, so the decoder also tries a few likely starts inside a high-entropy section, not just the section head. Result: "rc4" with the recovered key, then the inner PE with `http://c2.evil.tech/gate.php`, in 1.8 s.
- Known-plaintext key search for repeating-key XOR: assume the payload starts with MZ or a zlib header, derive the key from it, verify. A single-byte key is now reported as "single byte 0x5a" rather than "repeating key 2 bytes".
- `profile --emulate` (and `profile --json`) now says what the file decodes to: "decodes its payload: xor ... -> zlib -> PE image (2048 bytes)" plus the recovered indicators, next to the write-then-execute line.
- Timings on the fixtures: reddit-enc.exe 0.32 s, reddit-enc-key.exe and reddit-enc-len.exe 0.32 s, rc4.exe 1.8 s, aesctr.exe 2.5 s (still not decoded), reddit-plain.exe 0.5 s (correctly reports nothing to decode).
- Still missing: AES (ECB/CBC/CTR), ChaCha20, TEA/XTEA/XXTEA, and two-layer chains over compressed data with a long key (reddit-enc-two.exe).

## 2026-12-03 - Automatic decoding of an unknown payload (`don FILE decode`,

Automatic decoding of an unknown payload (`don FILE decode`, `--json`, `--out FILE`):
- Works out the scheme itself, layer by layer, and says which one worked: compression first (zlib, gzip, raw deflate, LZMA, and a stream that sits behind a length prefix), then base64/hex wrappers, then single-byte XOR over all 255 keys, repeating-key XOR with a key-length search (2 to 32 bytes, two plaintext assumptions), RC4 with keys taken from the file's own strings and byte windows, and a blind two-cipher chain (single-byte XOR followed by a repeating key) for stubs that do both.
- Every region is tried (each section, the overlay, the whole file) and the best result wins. Bounded: 64 MB per region, 4 layers, 20 second budget per file; a decode that returns the input unchanged is never counted, and weak text is not reported as a recovery.
- The report names method, key and layer count, then what came out: PE image (parsed), compressed stream, text or binary, with indicators and strings. `--out` writes the decoded bytes to disk for re-reading; nothing is executed.
- Verified on the fixtures: reddit-enc.exe decodes as "xor single byte key 0x5a" then "zlib" to a PE image carrying http://update-checker.example-cdn.net/gate.php; reddit-enc-key.exe (key 0xc3) and reddit-enc-len.exe (4-byte length prefix before the zlib stream) decode the same way. Timing: 0.12 s per file.
- Known gaps, measured not guessed: reddit-enc-two.exe (two chained XORs over compressed data) does not decode yet, because the key guess for a repeating key needs plaintext with dominant bytes and compressed data has none; the RC4 and AES-CTR crypter fixtures do not decode yet either, because their keys are not stored as a plain byte window in the file. Those need a known-plaintext key search (guess the zlib/PE prefix, derive the key from it) and key candidates from instruction immediates.

## 2026-12-03 - The "clean file with an encrypted payload" case

The "clean file with an encrypted payload" case, built and measured:
- Two look-alike fixtures ship in `tests/fixtures/`, with the generator (`gen.py`): `reddit-enc.exe` (payload zlib-compressed then XOR 0x5A, decrypted in place at runtime, jumped into) and `reddit-plain.exe` (same wrapper, payload stored in the clear). The payload is a small PE carrying a URL, a Run-key path, a mutex, a user-agent and a schtasks command line. Nothing here is malware and nothing is ever executed.
- What Don sees on the encrypted one: entropy flags .data (256-byte window, peak 7.26); strings find none of the five indicators; the bundled YARA ruleset (2,770 rules) matches nothing; carve finds nothing; xstrings finds nothing; packed says "suspicious +2: no imports at all"; emulation reaches the decode loop and reports write-then-execute at 0x140002000 after 2,128 interpreted instructions. That is the honest picture: a static tool sees an encrypted blob and cannot read through it without the decoder.
- What Don sees on the plain one: 4 of 5 indicator strings, the `scheduled_task_cli` rule, one embedded PE recovered by carve (2,048 bytes, md5 e18a73f5...), capa HTTP user-agent rule.
- Fixed while measuring: `profile --emulate` used to call the encrypted fixture "ordinary program: no malicious pattern matched". When emulation observes code being written into memory and then jumped into, the profile now says "unpacks or decrypts code in memory [medium confidence]" and lists the write-then-execute event under "what it does", instead of falling back to ordinary.
- CLI help fixed: `capa` and `rules` had each other's descriptions after the last change; each now describes itself.

## 2026-12-03 - capa rule matching, static:

capa rule matching, static:
- `don FILE capa` runs Mandiant's capa rules against the file. 620 rules from capa-rules v9.2.1 (Apache-2.0) ship under `rules/capa/`, unmodified, with the licence and a note on what was left out (`nursery/` - the experimental set capa itself does not ship - and the two-rule `malware-family/` set. `--rules DIR` points at another folder, `--list` prints the rule counts per namespace.
- The YAML capa reads is read here too, as a tree: features `api`, `property/read`, `property/write`, `string`, `substring`, `regex`, `number`, `bytes`, `mnemonic`, `import`, `export`, `section`, `format`, `arch`, `os`, `characteristic`, `match: <rule>`, and the logic `and`, `or`, `not`, `N or more`, `count(...)`, `optional`, `description`. `match:` is evaluated recursively against the same folder, with a depth limit.
- Facts come from what Don already extracts: imports (dll.function), strings, immediates and mnemonics from the code it decodes, section names, exports, and a few characteristics it can compute (contains PDB path, embedded PE, nzxor, call $+5).
- Honest limits, printed with the results: 89 of the 620 rules need a feature this build cannot compute (operand `offset:`, `call:` targets, .NET properties) and are listed as skipped, never as clean misses. And the evaluation is file-level: a rule that asks "this function calls X after Y" is answered as "both are present in this file", which can match more than capa would. Rules that only ask about file-level facts are exact.
- Measured: 620 rules load in 28 ms per file; on the corpus files 16 to 22 rules matched each, 4 on the AES-CTR fixture. Non-PE files get a plain sentence instead of an error trace.
- Dependencies added: `serde_yaml_ng` (MIT/Apache-2.0) for the rule YAML. `rules/capa/README.md` says where the rules came from and what the evaluation covers.

## 2026-12-03 - Rules tab, now usable with a real rule folder:

Rules tab, now usable with a real rule folder:
- "choose rules folder..." picks a folder of .yar/.yara files (subfolders included) and switches the tab to the full YARA engine. "full YARA engine" toggles it by hand, and with no folder chosen it runs the bundled ruleset through yara-x instead of the subset matcher.
- Results read top-down: how many rules matched out of how many were loaded from how many files, then one block per rule - severity, rule name, namespace (which file it came from), description, tags, and the matched strings with their offsets and a readable preview.
- Rule files that fail to compile are listed under the results with the reason; the rest still run.
- Compiling and scanning happen on a worker thread, so the window stays responsive while a folder of rules is compiled.
- Severity order fixed: a rule that says "warn" now ranks above "info" instead of last.
- Verified in the window on a real file: bundled ruleset through yara-x, 4 of 2,770 rules matched, no compile errors, namespaces and string offsets shown.

## 2026-12-03 - Real YARA engine, rules from a folder:

Real YARA engine, rules from a folder:
- `don FILE rules --dir FOLDER` compiles every `.yar`/`.yara` file under the folder (subfolders included) with yara-x 1.25.0 (VirusTotal, BSD-3-Clause, pinned, offline, no telemetry) and runs them. Each rule file is its own namespace, so a match says which file it came from.
- Matches are first class: rule name, namespace, tags, `meta:` severity and description, and the matched strings with their offsets (up to 64 per rule, printed as a short readable preview). `--json` gives the same as structured output with `engine`, `origin`, `rule_files`, `rules`, `compile_errors` and `matches`.
- `--list` prints every rule that would run, one per line, with its file.
- One broken rule file no longer stops the run: it is reported under "rule files that did not compile" and the other files still run.
- `--yara` runs the bundled ruleset through yara-x instead of the subset matcher: 2,770 rules compiled, 4 matched on the test fixture, 0 compile errors. Rule files that use `pe.` / `hash.` / `math.` without the import line get it added, because the subset engine never needed it.
- `rules/example.yar` ships as a starting point, with a short `rules/README.md`.
- Measured: compile 3.7 ms for a small rule file, scan 25 microseconds; a 291-crate dependency tree, about 9 minutes cold build on this machine, 1m45s for the final crate. Binary sizes grew from 42.4 MB to 78.7 MB (CLI) and 40.6 MB to 58.4 MB (GUI); the package still ships source, so the download does not grow.
- The built-in subset engine stays: it needs no third-party code and still runs when no rule folder is given.

## 2026-12-03 - Interface pass (the window should look finished

Interface pass (the window should look finished, not just work):
- The PE header panel no longer cuts off its values. Labels are shorter ("Entry Point", "Symbol Table Pointer", "Optional Header Size", "Initialized Data", "Uninitialized Data"), values have room for a full 64-bit address, and hovering a row shows the whole text. Checked on a real file in a 1360x840 window: no ellipsis left in that panel.
- The window now opens on a proper empty state instead of one line of grey text: a card that says what Don opens (Windows program, archive, script), a button that opens the file picker, a reminder that a file can be dragged onto the window or opened with Ctrl+O, and the files opened before, one click each.
- Ctrl+O opens a file from anywhere in the window, and the top bar shows the shortcut next to Ctrl+K so it can be found.
- Guard test repaired: the "project text is English" test was failing on a Cyrillic letter used as an example in a comment and on an emoji in the README heading. Both are plain English now, and the test passes again.
- Tests: 137 unit tests, 0 failed, plus the text guard.

## 2026-12-03 - Plain-sentence output pass (first chunk):

Plain-sentence output pass (first chunk):
- A file that starts with MZ but whose headers are damaged no longer produces "this command needs a Windows PE file; X is unknown". It now says: "X starts like a Windows program (MZ) but its headers are damaged, so this command cannot run on it. `don X triage` still reads it as far as it can, and `don X sections` may show what survived".
- Dynamic results no longer print Rust debug formatting: "CAPE task Some(42), score Some(7.5)" became "CAPE task 42, score 7.5", with plain wording when the server reports no id or no score. The HTML and Markdown exports got the same treatment.
- Measured timings on this machine (static info on the release build): 314 MB file 5.3 s, 33 MB file with 60,000 section headers 1.1 s, 1.5 MB file with 4 MB of strings 0.8 s, ordinary 1.5-2.5 MB binaries 0.06-0.08 s.

## 2026-12-03 - - AES-CTR crypter fixtures, with the code shipped:

- AES-CTR crypter fixtures, with the code shipped: `tests/fixtures/crypt-aes.s` is a real AES-128 implementation (SubBytes, ShiftRows, MixColumns, AddRoundKey, 10 rounds, CTR keystream) written in assembly for the interpreter, plus `crypt-aesctr.exe` (decrypt into an allocated buffer) and `crypt-aesctr-inplace.exe` (decrypt in place). Both recover their payload and its hidden indicators; the stub runs ~781,000 interpreted instructions before the hand-off. RC4's assembly ships too (`crypt-rc4.s`). The Python that builds the fixtures ships as `mk_aesctr.py`, so the encryption side is checkable against the assembly.
- The recovery no longer lists the same recovered payload twice when the stub writes inside the loaded image (the image dump already covers those pages).
- CAPE connection test: `don FILE dynamic --test` (and the same call from the GUI later) asks the server for its status page and answers in plain words - "connected to CAPEv2 2.2, 3 task(s) known, 2/3 machine(s) ready - the token works and the API answers" - or says exactly what failed and where to look (address, port 8000, server running). Nothing is uploaded and no --yes is needed.
- CAPE discovery: `don FILE dynamic --discover [--port N]` probes this machine and the local /24 on the usual port and lists any CAPEv2 that answers, then tests the first one. It only asks each address for its status page; nothing is uploaded.
- Tests: 137 unit tests, 0 failed, including the two AES recovery tests and two mock-server tests for the connection check (a server that answers, and one that is not there).

## 2026-12-03 - Payload recovery (the headline of this build): an encrypted sample

Payload recovery (the headline of this build): an encrypted sample can now be opened instead of only flagged.
- `don FILE unpack --emu` runs the stub inside the interpreter (nothing executes on the host), lets it decrypt itself, detects the hand-off (write-then-execute) as the OEP candidate, dumps the memory, and then looks for a complete PE image in what the stub produced - both in the loaded image (decrypt-in-place) and in regions the stub allocated for itself (VirtualAlloc path, reported as "recovered from allocated region 0x... (N bytes written by the stub)").
- A recovered image is re-analysed as a new PE and its indicators are printed, so an opaque file becomes readable: on a self-built XOR crypter the outer file shows nothing and the recovered layer yields the hidden URL and domain.
- Layers: a recovered image is searched for another layer, up to 3 deep, and a nested layer gets its own line ("recovered layer 2: PE image at dump offset 0x600"), so a stub -> layer 1 -> layer 2 chain reads as a chain with what was found at each step.
- The unpacking window is adaptive: the old fixed 2,000 steps after the hand-off cut long decryption loops in half. It now keeps running while memory is still being written and stops 2,000 quiet steps after the last write, with a hard ceiling that reports "decryption did not finish" instead of hanging.
- When nothing is recovered the output says so and the encrypted verdict stands; silence is never the answer.
- Tested with five new unit tests that run the interpreter end to end on four benign self-built crypter fixtures (XOR in place, XOR into a VirtualAlloc buffer, real RC4 in assembly, and a two-layer chain), all shipped in tests/fixtures with the scripts and assembly that build them. 135 unit tests total.
- Limits, unchanged and stated in the output and docs: 64-bit only, no direct syscalls, no kernel-level tricks, and nothing that only decrypts inside a real system process.
Indicator sweep, both directions (false positives and missed indicators), from a widened adversarial corpus:
- MISSED: IPv6 addresses were not extracted at all. They now are, in the same IP list (JSON key `ips`, unchanged), and the CLI/GUI label reads "IP addresses". The parser accepts 1-4 hex groups, at most one "::", an embedded IPv4 tail only as the last group, and requires 8 groups without "::". Clock times (12:34:56), MAC addresses (00:1A:2B:3C:4D:5E) and C++ scope fragments (std::dec, ::a) are rejected. STIX export writes ipv6-addr for them instead of ipv4-addr.
- MISSED: the TLD list had 46 entries, so real indicators such as evil.tech, bad.store or x.icu were not reported as domains. The list now covers the classic gTLDs, the abused new ones (icu, buzz, sbs, cyou, cfd, top, xyz, ...) and the common country codes. TLDs that are also ordinary file extensions (name, zip, data, file, ...) are deliberately left out so "abi.name" and "nested.zip" stay plain strings.
- FALSE POSITIVE: an e-mail address was reported from a URL's userinfo - "http://user:pass@example.com/x" produced "pass@example.com". Userinfo is no longer an e-mail; a mailto: address still is.
- FALSE POSITIVE: a domain glued to a non-ASCII letter was reported as a fragment (a domain preceded by a Cyrillic letter produced "xample.com"). A candidate that is a slice of a longer word is dropped.
- Tests: 130 unit tests (was 127), including the new IPv6 and TLD cases and the junk cases above.
- Adversarial corpus added: 22 hand-built files - 3000 and 60000 section headers, a 300 MB file with a huge overlay, 5000 import DLLs, 20000 export names, 40-level nested and self-referential resource directories, absurd section sizes, UTF-16 and homoglyph string soup, and truncations at eight offsets. All 155 files (133 + 22) pass: 0 panics, 0 timeouts, 0 invalid JSON, 0 text/JSON disagreements, 42 graceful non-PE refusals.

## 2026-12-03 - From a real user's report of a hidden/encrypted sample

From a real user's report of a hidden/encrypted sample and a broad corpus pass:
- ENCRYPTED SAMPLES ARE NEVER QUIET. New finding and verdict level "encrypted / not statically resolvable" (src/verdict.rs, is_opaque_full): fires when most of the file's bytes sit in one high-entropy section (>= 7.2), or the entry point itself is in ciphertext, or a single non-executable data section of at least 32 KB holds >= 30% of the file at entropy >= 7.5 - with <= 8 sections. The reasons carry the evidence (section name, entropy, share of the file, import count) and one line states the limits plainly: Don does not unpack unknown crypters, and direct syscalls and user-mode injection into a real system process are beyond the built-in emulator, so the honest verdict is "encrypted, statically opaque, needs a sandbox or kernel-level tracing". triage prints a "payload :" line with the same wording, and the GUI packing card shows the level in red. Dynamic evidence can no longer downgrade the level.
- URLs went through the same tightening the domain list got: a URL now needs a real host - valid IPv4, or a hostname with valid labels and a plausible TLD (the public TLD list plus special-use suffixes such as .local and .invalid, and any 2-24 letter TLD). A single-label host is kept only when a port or a path follows it, so "http://localhost:8080/x" and "http://your-server/api" stay while "https://H", "http://empty", "http://.serialNumber..." and "ftp://ws://wss://..." are dropped. Glued text after a port is cut. The script/JS URL extractor applies the same rule.
- Section entropy can no longer print "-0.000" (clamped at zero).
- CAPE dynamic mode parses what the sample touched: registry keys read/written/deleted, file paths read/written/deleted, and DNS lookups, each shown as its own group in the Dynamic tab and in the exported HTML/Markdown/JSON. Processes now carry the parent pid and the tab shows them as a parent/child tree so an injection chain reads as a chain.
- Security: don.conf (which can hold the CAPE API token) is written 0600 on unix, the same way the AI key file is.
- Screenshots: the Dynamic tab fetches the sandbox's screenshots for the finished task (up to four PNGs) and shows them as images; a non-PNG answer is skipped instead of breaking the view. The decoder is tested against real RGBA, RGB and grayscale PNG bytes and refuses junk without panicking.
- Resume: `don FILE dynamic --task <id>` collects an already-submitted CAPE task instead of uploading again (no --yes needed, nothing leaves the machine), and a wait that times out now says so with the task id to re-run with. The GUI Dynamic tab has a "collect a task already submitted" field and button for the same thing.

## 2026-12-03 - Two fixes from a real user's CLI output:

Two fixes from a real user's CLI output:
- IOC domains: a token used to count as a domain as soon as its last label was in the TLD list, so junk strings like `_.in`, `t.us` and `v.gq` (one-character label, or an underscore) were reported as domains. A hostname now needs two or more labels, each 2-63 characters, ASCII letters/digits/hyphen only, no leading/trailing hyphen, no all-digit label, a letter left of the TLD, and a known TLD. Anything that fails stays in the plain strings list. The same rule now gates the classified-strings email list, so `a@b.zz` is no longer an email. Trade-off: a one-character label is rejected, so a real short host such as `t.co` is treated as a plain string; a full URL containing it is still reported.
- Interesting APIs: imports that ship in nearly every modern executable (IsDebuggerPresent, CheckRemoteDebuggerPresent, OutputDebugString, GetProcAddress, LoadLibrary*, FindFirstFile/FindNextFile, VirtualProtect, VirtualAlloc, CreateThread, CreateProcess*, WinExec, ShellExecute, OpenSCManager/CreateService/StartService, RegOpenKey/RegSetValue/RegCreateKey, process enumeration, GetLogicalDrives, GetKeyState, SetFileTime, MoveFileEx) are marked `common` and reported in a separate "common capability" block instead of per-API findings, in the CLI, the GUI card and the GUI APIs tab. The Ex-variants that act on another process (VirtualProtectEx, VirtualAllocEx, WriteProcessMemory, ReadProcessMemory) stay notable. In the capability score a category backed only by common imports counts at half weight and says so in its contribution line. JSON output gains a `common` boolean per hit (additive).

## 2026-12-01 - GUI parity with the CLI (native egui):

GUI parity with the CLI (native egui):
- NEW Views tab: graph, callgraph, switches, deadcode, timeline, xrefs, xstrings, similar, profile, ransom, known-good, batch, vm-correlate, each with labeled controls (format selector, target address, second-file field + Browse, artifacts folder, batch folder / HTML / baseline), run, copy and save-to-path.
- Packers tab: "unpack (static)" and "try emulator-assisted" buttons call the same functions as the CLI.
- Settings: UPX wording corrected (native decode first; `upx -d` is an optional fallback).
- Title bar: long file names truncate with a tooltip; the known-good pill no longer overlaps.
FIXES:
- `triage --csv` on a folder: PE rows had an empty verdict and score 0 (the PE triage has no verdict line), so a high-rules file sorted last and --min-score skipped it. Now uses the rules line (level and score).
- vm-correlate no longer reports an imported API family as "confirmed by the run" unless the run holds matching activity; capability-only families are listed as not observed.
- Unpack summary says "structurally valid, re-parsed" and no longer claims the output is runnable.

## v1 (build 110, 2026-12-01)

AI summary (opt-in, your provider, your key):
- NEW `don FILE ai-summary --provider openrouter|openai|anthropic|gemini --model EXACT-ID [--base URL]` (src/ai.rs): sends the finished STATIC analysis report text to your chosen LLM provider and prints its plain-language summary. The file itself is never uploaded; only the report text leaves the machine, and every run says so.
- Multi-provider wire formats: OpenAI-compatible chat completions (OpenRouter included, with x-title and optional DON_AI_SITE_URL referer headers), Anthropic /v1/messages (x-api-key + anthropic-version), Gemini generateContent (x-goog-api-key).
- Keys: `--set-key` reads from stdin into a local-only file (ai_key_<provider>.txt next to don.conf, 0600 on unix) or env vars (DON_AI_KEY_*, OPENROUTER_API_KEY, ...); `--forget-key` deletes. Keys are never printed (masked display only), never in the repo, archives, binary, or logs.
- The configured model id is used VERBATIM - there is no fallback, so a ":free" OpenRouter model can never silently become its paid twin. HTTP 402 answers say so explicitly.
- Mock-server tests pin every provider's request shape (path, auth headers, exact model string), error messages (401/402/404/429, empty reply), key masking and local storage.
- GUI Settings wiring lands in the next build.

## v1 (build 109, 2026-12-01, replacement: codec withheld)

PECompact v2 identification (vendor-documented):
- NEW PECompact v2 identification (src/packers.rs) by the vendor's own AV-interop document (https://bitsum.com/pec2av.htm): the SEH-entry loader pattern at the entry point (fs:[0] frame, intentional exception, 'PECompact2'/0 or 'PEC2'/0 signature) and the '2CEP' marker in the first section's normally-zero PointerToRelocations field. Reports "PECompact v2" with the matched evidence. This identification is original work from a public vendor document and carries no third-party code.
- WITHHELD: a JCALG1 decompressor port (PECompact v2's default codec, from jeremycollake/jcalg1) was developed and round-trip tested against test-built streams covering every decoder path, but is EXCLUDED from this package: the repo license.txt conditions use on (a) notifying the author and (b) attribution, condition (a) is unresolved, and bitsum.com's separate MIT description conflicts. It returns only after the redistribution terms are satisfied or resolved. No PECompact decompression or reconstruction is claimed in this build.
- Also: build 108 wording corrected below - the adler32 check is an integrity/corruption check combined with structural validation and a full decode round-trip, not cryptographic proof, and false-positive statements describe only the tested corpus.

## v1 (build 108, 2026-12-01)

Scrambled/modified UPX recovery (UPX$HIT / UPX PRIME family):
- NEW scrambled-PackHeader recovery (src/gpl/upx.rs): scramblers of the UPX$HIT / UPX PRIME family destroy the "UPX!" PackHeader magic and often rename the UPX0/UPX1 sections so signature scanners see nothing. Don now screens every file offset with the standard PackHeader field rules + header checksum (which does not cover the magic), then validates each candidate by fully decompressing the block and requiring the adler32 integrity checksum of the unpacked data to match the header's u_adler (a corruption check, not cryptographic proof) plus the presence of the original-PE trailer and a clean re-parse of the rebuilt file. On success the usual rebuild runs (calltrick unfilter, imports, relocs, resources) and the report states the recovery and the header offset.
- Detection (src/packers.rs): a structurally valid magic-less PackHeader reports "UPX (scrambled PackHeader)" with method, sizes and offset instead of only the vague "modified UPX?" heuristic.
- Routing (src/unpack.rs): `don FILE unpack` routes scrambled files into the native UPX engine even with renamed sections and no UPX signatures.
- Tests: magic-zeroed and magic+sections-renamed variants of a real UPX-packed fixture recover with .text byte-identical to the pre-pack original and pass Don's own PE parse; detection names the scrambler; the CLI end-to-end path works; the adler32 integrity gate plus structural validation rejected every ordinary PE and random buffer in the tested corpus.
- Honest scope: covers scramblers that leave the PackHeader fields after the magic intact (the common UPX$HIT / UPX PRIME style). UPX$HIT's optional double-stub XOR layer (retdec documents it behind a signature database Don does not ship) is not covered yet. Recovery is verified on synthetic scrambles of a benign UPX-packed fixture, not on real in-the-wild scrambled samples.

## v1 (build 107, 2026-12-01)

- NEW ASPack LZX stream decoder (src/aspack_lzx.rs, ported from pedump's misc/aspack/lzxdec.c, MIT, based on ASPack Unpacker v1.00 by Dr.Golova, see NOTICE): the LZX-alike codec ASPack 2.x uses for its compressed data - bit reader, sliding-window dictionary, four canonical Huffman decoders with table rebuilds mid-stream, phrase/offset history handling. Bounds-checked throughout; malformed streams fail cleanly.
- Verified against a hand-built reference stream (literals + LZ phrases) decoded byte-exact by pedump's reference C decoder before committing; garbage and truncated streams are rejected without panics.
- Honest scope: this is the raw stream codec. Where that stream sits inside an ASPack-packed PE is version-specific and not documented in the ported sources, so `unpack` keeps the existing ASPack recovery behavior until the stream layout is pinned from a real sample or a documented source.

## v1 (build 106, 2026-12-01)

MPRESS is now fully unpacked, not just recovered:
- NEW full static MPRESS unpacker (src/mpress.rs, ported from RetDec's MPRESS plugin, MIT, see NOTICE): unpacking-stub version detection (seven known stubs, MPRESS 1.01 through 2.12-2.19), packed-content header parse, LZMAT and LZMA decompression, E8/E9 jump/call displacement fixup, fix-stub detection (10x / 127-20x / 21x families), import-hints walk with full bounds checking, .imports section + ILT/IAT rebuild, original entry point restore, relocation directory restore, and PE reassembly with shifted sections. PE32 only, same as the RetDec plugin.
- NEW LZMAT decoder: bit-exact port of the reference decoder, validated against reference-encoder fixtures (roundtrip byte-exact) and hardened against garbage input. The encoder never ships; fixtures are generated offline.
- `don FILE unpack` upgrades MPRESS from STRUCTURAL RECOVERY ONLY to a real unpacked PE (falls back to structural recovery on unknown stub versions). Deliberate simplification vs RetDec: the unpacked section keeps the .MPRESS1 layout instead of being re-split into .text/.data pieces; every original RVA stays valid; output is verified structurally (re-parsed cleanly), not by execution.
- Verified against synthetic MPRESS-layout fixtures built with the reference encoder (no real MPRESS-packed sample on this machine; MPRESS is Windows-only). Real-sample verification is pending and the coverage notes say so.

## v1 (build 105, 2026-11-30)

The packers phase starts (every public-method packer/protector gets ported, static decode only):
- NEW static packer recovery engine (src/packrec.rs, adapted from orcastor/unpack, MIT, see NOTICE): original-entry-point restoration (push/ret and tail-jump OEP finders), import-directory repair by descriptor-table scan, section-flag and checksum fixup.
- NEW ASPack recovery: stub layout identification (2.1 / 2.12 / 2.42 / OTHER) and the legacy literal/back-reference block codec - blocks are decoded in place, so 2.12/2.42-layout files come out with their compressed data actually restored, not just relinked.
- NEW aPLib decoder: raw aPLib streams and AP32 containers (size + CRC-32 validated). aPLib is the codec behind several packers and is now available to the unpack pipeline.
- `don FILE unpack` now handles non-UPX packers: ASPack gets full recovery; FSG, Petite, PECompact, NsPack, MPRESS, WinUpack, MEW and kkrunchy get entry-point + import restoration and are honestly labeled STRUCTURAL RECOVERY ONLY (code still packed) until each codec is ported. Files with no known packer and VM-based protectors still point to `unpack --emu`.
- Detection widened: PESpin, PEBundle, yoda's Protector/Crypter signatures added.

## v1 (build 104, 2026-11-30)

UPX is now unpacked completely, no exceptions:
- NEW compressed-export rebuild (port of UPX's PeFile::Export convert/build + rebuildExports, GPL-2.0+ in src/gpl): when UPX relocates a DLL's export table, Don now rebuilds the full export directory at the original RVA - names, ordinals, address table, and forwarder strings - instead of leaving it empty. Verified byte-identical to official `upx -d` in every section on a DLL fixture carrying 2 exported names and a forwarder (KERNEL32.Sleep).
- This closes the last UPX gap: NRV2B/2D/2E + LZMA decompression, calltrick filters, imports, base relocations, resources, overlay, and now exports are all restored.

## v1 (build 103, 2026-11-30)

Deep re-audit of all three Malware-Analyzer repos, feature by feature; everything not already covered is ported:
- NEW `don FILE elf` / `elf_scan`: ELF32/64 header, DT_NEEDED dependencies, RPATH/RUNPATH with $ORIGIN and writable-path hijack findings, imported/exported dynamic symbols, stripped detection, entry-point section, per-section entropy, full text report. Wired into `don FILE` triage (dependencies line + findings) and `don FILE export` (elf.txt).
- NEW image EXIF scan (JPEG APP1 + PNG eXIf): Make/Model/DateTime/Software/GPS coordinates, shown in `don FILE` image triage.
- NEW ROT13 indicator reveal: ROT13-decodable URLs/paths/commands in strings are revealed and flagged in CLI and GUI Strings tab.
- NEW recommended actions in `don FILE` triage: concrete advice lines (perimeter blocking, unpack-first, macro handling) matched to the verdict.
- Skipped with reason: filesystem-mtime listing (marginal), >200-imports heuristic (already covered by import-table analysis), Flask web UI (native egui GUI instead), repo AI/VT features (separate planned builds).

## v1 (build 102, 2026-11-30)
- UPX native unpacking now produces a structurally valid PE (re-parsed): imports (descriptors, names, IAT thunks, ordinals), base relocations (delta stream decode, 16/32/64-bit, block rebuild) and resources (full directory tree + blob copy-back) are restored the way UPX's own `upx -d` does, plus overlay preservation. Verified byte-identical to official `upx -d` on every section for NRV2B/NRV2E/LZMA, 32-bit and 64-bit samples. Don still never executes anything. UPX-compressed exports (rare, mostly DLLs) are noted but not yet rebuilt.

## v1 (build 101, 2026-11-30)
- Feature audit of the three Malware-Analyzer repos (souravkr529/Malware-Analyzer, Kartavyajoshi/MALWARE-ANALYZER, Muhammad-Hayyan/Malware-Analyser) against Don. Already covered (same or deeper): PE/headers/imports/exports, hashes, strings, entropy, network IOCs (URL/IP/domain/email), yara scanning (Don ships 2769 community rules incl. equivalents of all six Kartavyajoshi rules), capability and MITRE mapping, packer detection (DIE signatures + Don's own), disassembly, Office/VBA macro recovery (MS-OVBA) and suspicious-keyword analysis, threat scoring/verdicts, JSON reports. Newly added deltas: Ethereum (0x+40hex) next to Bitcoin crypto-address detection; crypto addresses now appear in `don FILE ioc` output and the triage indicators line (they were only in `strings` classification before); crypto/base64 shapes are now also found embedded inside longer strings, not only as whole strings; base64-looking blobs that decode to readable text now show a decoded preview in string classification (inert text decode, nothing executed). ma1's AI-summary feature (genai.py) intentionally skipped: it sends file data to an external AI API, which violates static-only/local-only analysis. 4 new tests.

## v1 (build 100, 2026-11-30)
- Native UPX unpacking in pure Rust (new module src/gpl/upx.rs, GPL-2.0-or-later, ported from UPX/UCL with notices; the only GPL-derived code in the tree lives under src/gpl/). `don FILE unpack` now decodes UPX itself: PackHeader scan + checksum, NRV2B/NRV2D/NRV2E decompression (LE32/LE16/8-bit variants), LZMA blocks (2-byte UPX properties + raw LZMA1 via the lzma-rs crate, MIT), calltrick unfilter for filters 0x26/0x46/0x49, PE header + section rebuild. Adler-32 of compressed and decompressed data verified. Verified byte-identical .text against the official `upx -d` (NRV2B, NRV2E and LZMA files, 32- and 64-bit). The official `upx -d` binary remains the fallback for exotic variants. Honest scope: imports, relocations and resources are NOT rebuilt (UPX stores them in its own info stream); the output is a static-analysis dump that Don itself parses and analyzes, not a runnable program. 3 new tests on the t64-upx fixture.

## v1 (build 99, 2026-11-30)
- Browser extension analysis (new src/ext_scan.rs): Chrome/Edge .crx (Cr24 header) and Firefox/WebExtension .xpi are detected by content, unpacked in memory, and the manifest is risk-scored: high-risk permissions (cookies, webRequest(Blocking), nativeMessaging, history, tabs, downloads, management, proxy, clipboard, debugger, <all_urls>, ...), host permissions and content-script matches, update_url outside the browser store, background workers, missing CSP on manifest v2. Every JS file inside is run through the existing script scanner. Reported as capability, nothing executed.
- Electron asar support (new src/asar.rs): asar archives detected by content and in triage; `don app.asar asar` lists all files (path, size, executable/unpacked flags), `--extract DIR` unpacks statically. True-type detection learned Cr24 and asar.

## v1 (build 98, 2026-11-30)
- Generic sandbox unpacking: `don FILE unpack --emu [--out dump.bin]` runs the packing stub inside Don's CPU interpreter (never on the host), stops ~2000 instructions after the first write-then-execute jump (original-entry-point heuristic) and dumps the live image regions to a file for further static analysis (strings/DIE/rules all work on the dump). 64-bit samples only; the dump is a mapped-layout memory snapshot, imports are not fixed - said so in the output. Found and fixed a real emulator bug while testing against a UPX64 stub: `movsxd` was zero-extending instead of sign-extending, corrupting every negative match offset in decompressor code. Honest status: the mechanism is verified on a synthetic write-then-execute stub (unit test dumps the written bytes at the detected OEP); the real UPX64 NRV stub currently outruns the interpreter subset after ~900k instructions (reported as a coverage limit, not hidden). UPX itself still unpacks via the official `upx -d` tool; commercial protectors are not unpacked.

## v1 (build 97, 2026-11-30)
- APK deep scan, round 2 (clean-room, inspired by the APKiD approach; rednaga/APKiD ships no licence file so no code or data was copied - the marker-name table was written from publicly documented facts). APKs now report packer/protector markers from zip entry names (360 Jiagu, Bangcle, ijiami, Tencent Legu/T-Sec, Alibaba Jiagu/SecurityGuard, Baidu, SecNeo DexHelper, NetEase, NAGA, APKProtect, pairip) with an explicit "the real DEX is decrypted at runtime, static results cover the stub only" note, plus app-framework markers (Flutter, React Native, Cordova, Capacitor, Xamarin, Unity/IL2CPP, Unreal, Godot, Kivy/Python, Qt, Adobe AIR). APK v1 signing certificates (META-INF/*.RSA/.DSA/.EC) are parsed with the build-96 X.509 parser: subject, issuer, serial, validity window, EXPIRED and self-signed state.

## v1 (build 96, 2026-11-30)
- Full Authenticode certificate details, fully static and offline (new src/certparse.rs DER/X.509 parser). The `cert` command, the GUI certificate card and reports now show, per certificate in the embedded chain: subject (CN/O/OU/C...), issuer, serial, SHA-1 + SHA-256 thumbprints, valid-from/valid-to with expired / not-yet-valid state, and self-signed detection. Timestamp countersignature presence (RFC3161 + legacy OIDs) is reported. Clear flags: DIGEST MISMATCH, SELF-SIGNED, EXPIRED, NAME MIMICRY? (subject claims a watched vendor like Microsoft but is self-signed or issued by an unrelated party), unknown-issuer heuristic, missing timestamp, and an explicit offline-limits line (RSA/ECDSA signature, Windows root-store chain trust and CRL/OCSP revocation are NOT verified offline). Verified against openssl ground truth (serial + SHA-1 thumbprint match exactly) on a real two-cert chain fixture and a self-signed fake-Microsoft fixture.

## v1 (build 95, 2026-11-30)
- Community rule harvest, round 2: five more public collections reviewed, licence-checked and bundled through the engine-subset filter with per-rule `// source:` attribution: InQuest/yara-rules (MIT, 6 rules), tenable/yara-rules (BSD-3-Clause, 5), volexity/threat-intel (BSD-2-Clause, 94), MalGamy/YARA_Rules (DRL 1.1, 1), reversinglabs/reversinglabs-yara-rules (MIT, 0 embedded: all 1547 rules use uint*/at/hex-jump features outside the engine subset; kept on the reviewed list). CybercentreCanada/CCCS-Yara (MIT) reviewed: it is a validator/spec repo, not a ruleset. Bundled community rules now total 2769 (was 2663). Licence texts under samples/community-rules/<source>/; SOURCES.md updated with per-repo counts.

## v1 (build 94, 2026-11-30)
- Protector detection tested and strengthened. Fixed a bug where section-name signatures never fired on dotted section names (e.g. ".MPRESS2"): real MPRESS 2.19 binary is now named MPRESS with section evidence, matching the DIE database result ("MPRESS 2.01-2.19"). Added entry-point stub signatures for Obsidium (DIE compareEP rules 1.0.0.59 / 1.0.0.61 / E84719), reported as "entry-point bytes ... at file offset ... (protector stub)". New look-alike fixtures (Obsidium, Themida, VMProtect, Enigma, ASPack: benign PEs with protector-typical sections/entry stubs, nothing executed) verify both the built-in packers scan and the DIE database name each protector. Real MPRESS tool bundled as a test fixture (its licence permits unmodified redistribution; licence text alongside). Commercial protectors (licensed Obsidium/Themida/VMProtect) could not be tested against real protected output; coverage is via their documented public signatures.

## v1 (build 93, 2026-11-30)
- GUI archive view: opening a ZIP-family archive in the app now shows the Archive scan window: overall verdict, findings list, and a clickable table of every file inside (name, size, true type, verdict, flags, nested archives indented). Clicking an entry re-extracts it in memory and shows its full triage analysis below, with a Copy button. Nothing executed, nothing written to disk.

## v1 (build 92, 2026-11-30)
- Archive scanning: `don FILE.zip archive` opens a whole ZIP-family archive, extracts every entry IN MEMORY (nothing executed, nothing written to disk) and statically scans each file inside: true type from content, per-file verdict, extension-mismatch and zip-slip flags, nested archives opened recursively (depth 3), and an archive-wide overall verdict with a findings list. Safety limits: 2000 entries, 256 MB uncompressed total, per-entry inflate caps, 100 fully-triaged files; limits are stated in the output. CLI + JSON now; clickable GUI archive view follows in 93.

## v1 (build 91, 2026-11-30)
- True file type from content, never the name: every triage (CLI + GUI) now prints "true type : ... (from content, not the name)" and a "name check" warning when the extension lies - an EXE renamed .jar/.bin/.dat, a PowerShell script renamed .txt, and so on across PE, ZIP/JAR/APK/Office, PDF, RTF, OLE2, ELF, Mach-O, RAR/7z/gzip/bzip2/xz/CAB, images, Python bytecode and scripts (PowerShell/VBScript/JScript/batch/HTA/WSF/SCT/reg/url sniffed from host syntax, so a JScript running "powershell -enc" still reads as JScript).
- Detect-It-Easy YARA rules now bundled per the owner's explicit decision: packer.yar, crypto_signature.yar and packer_compiler_signatures.yar (GPL-2.0, 86 of 1820 rules fit don's engine subset) run in the default ruleset as clearly separated GPL rule files (src/data/die-yara-gpl.rules) with full GPL-2.0 text in samples/community-rules/LICENSE-GPL-2.0.txt and attribution preserved (author meta + per-rule source comments). Don's own code is GPL-2.0-or-later; this entry predates that licence change (2026-12-07). Verified: crypto fixture matches BASE64/ChaCha rules with author shown; zero false positives on clean corpus files.

## v1 (build 90, 2026-11-30) - milestone
- Full regression + corpus end-to-end: 18 varied benign look-alike samples (Go 32/64-bit EXEs, real UPX 5.0.2 NRV/LZMA packed 32+64-bit, DLL, driver-subsystem PE, GUI-subsystem PE, Delphi-layout-like, NSIS-like and Inno-like installers with overlays, locker look-alike, PowerShell/VBS/JS/batch scripts) run through triage, packers, compiler, emulate, and report. All 18 reports generated; UPX detected in all packed variants; NSIS/Inno/Go/MSVC toolchains identified with evidence.
- Emulator coverage up: SSE/AVX instructions are skipped with a reported count instead of stopping the run (vector values not modeled); new Xadd, Cmpxchg, Bt/Bts/Btr/Btc instructions; HeapSize and HeapReAlloc API stubs. MSVC-runtime samples now reach 30k+ instructions and 120+ observed API calls (was ~a few hundred instructions).

## v1 (build 89, 2026-11-30)
- DIE results now show the evidence behind every detection, like Detect It Easy itself: the matched database rule (script name), the concrete conditions that matched (signature/string/import/section hits with exact file offsets), and the entry-point location (file offset, RVA, VA, section) plus overlay location, in the CLI, the GUI Packers tab and the HTML/MD/JSON reports.
- `diedb` now also runs the DIE "Binary" generic file-type scripts (434 bundled) on non-PE files (archives, documents, images, ...); new `analyze_binary` engine mode.

## v1 (build 88, DIE in GUI and reports)
- Packers tab shows the Detect It Easy database results with script coverage; HTML/Markdown/JSON reports (CLI and GUI export) carry a Detect It Easy section.

## v1 (build 87, Detect It Easy database engine)
- New `diedb` command: runs the real Detect It Easy PE scripts (1132 scripts: packers, protectors, compilers, linkers, installers, signers) in an embedded JavaScript engine (boa) with a native host for the DIE PE API. Nothing from the file is executed. `--stats` shows how many scripts ran or failed and which host functions are still missing.
- Licence: DIE is MIT, boa is Unlicense/MIT; notices in assets/DIE-LICENSE.txt. Bundle built by tools/die_bundle.py.

## v1 (build 86, large files)
- XOR-PE carving is one pass instead of 255 (about 20x faster), entropy windows use a rolling histogram, hidden-string XOR search covers the first 16 MB of very large files. Triage of a 60 MB random-overlay file: 30 s down to 14 s.

## v1 (build 85, unified report)
- `report --md/--html` now works for scripts, Office files and APK/DEX too (same output files as PE reports).

## v1 (build 84, portable known-good list)
- `known-good --export-list FILE` and `--import-list FILE` (merge, invalid lines skipped, existing entries win).

## v1 (build 83, script coverage)
- JScript is told apart from VBScript; new PowerShell/batch rules (Invoke-WebRequest, BITS, bcdedit, wmic shadowcopy, bulk rename).

## v1 (build 82, runtime false-positive fix)
- Go/Rust programs: embedded runtime crypto tables and SetThreadContext no longer trigger injector or encryption-scheme claims.
- Emulator: GS-based TEB access (x64) and a larger TEB; Go binaries now stop later at an unsupported SSE instruction, reported as a coverage limit.

## v1 (build 81, emulation coverage)
- Emulator: file-walk APIs (FindFirstFile/FindNextFile/FindClose, logged as "enumerate" in the fake FS, empty directories), attribute/rmdir/temp-name/drive/volume calls, lstrlen/lstrcpy/lstrcat/lstrcmp, Rtl*Memory helpers, process token and privilege calls, Toolhelp snapshots, window/clipboard/cursor queries, CryptGenRandom (deterministic fake bytes), SHGetFolderPath. Everything stays fake: no real file, registry, process or network access.

## v1 (build 80, final name)
- The version is now plain "v1": GUI pill, `don --version`, package name (don-v1.zip). Later builds keep the name "v1"; this changelog numbers them.
- Everything from the beta series is included: static analysis, three dynamic layers, classification, false-positive handling, ransomware variant report, VirusTotal tab.

## v1 beta 79 (polish sweep)
- GUI pill and `--version` read "v1 beta 79".
- Build warnings cleaned up (unused results, needless parentheses and `mut`, never-used helpers marked). No behavior change.

## v1 beta 78 (GUI export + VT pill)
- GUI pill and `--version` read "v1 beta 78".
- GUI "Export report" (html/md/json) now includes the behavior/family guess, the ransomware variant report and, if you ran a VirusTotal lookup in this session, its result (never the key).
- Header shows a "VT malicious/total" pill after a VirusTotal lookup.

## v1 beta 77 (reports carry the new analysis)
- GUI pill and `--version` read "v1 beta 77".
- `report` (html / md / json) now always includes the heuristic behavior and family guess and, when present, the ransomware variant report.
- `report --vt` adds a VirusTotal hash-lookup section (opt-in, sends only the sha256, the API key is never written into the report).

## v1 beta 76 (VirusTotal tab + CLI)
- GUI pill and `--version` read "v1 beta 76".
- New last tab "VirusTotal": masked API key field (saved locally in vt_key.txt next to don.conf, never in reports/exports/logs), "look up by hash" (sends ONLY the sha256), big detection ratio (e.g. 12 / 70), threat label, type, names, tags, first/last seen, reputation, community votes, flagging vendors (all vendors on request), community comments, relations (contacted domains/IPs, dropped files).
- Separate upload button with an explicit confirmation checkbox: the file becomes available to VirusTotal and its partners and cannot be unshared. The checkbox resets after every use. Files over 32 MB are refused with a pointer to the website.
- CLI: `don FILE vt [--relations]`, `vt --upload --yes`, `echo KEY | don FILE vt --set-key`, `vt --forget-key`. Clear messages for bad key, plan limits, rate limit/quota (429), server errors.
- Transport is the system curl (Windows 10/11 ships it) with the key passed over stdin, not on the command line, so no TLS code is bundled. Env DON_VT_KEY / VT_API_KEY also work.
- Tested against a local mock VirusTotal server only (7 tests). Live VirusTotal was NOT tested (no key available).

## v1 beta 75 (ransomware variant report)
- GUI pill and `--version` read "v1 beta 75".
- New `don FILE ransom`: variant report with evidence for every claim - appended extension(s), ransom note filename/text, crypto scheme (AES-only / AES+RSA hybrid / ChaCha / RC4 / Windows crypto APIs), recovery sabotage (vssadmin/WMI/bcdedit/backup catalog), targeted file types and folders, payment channels (bitcoin/onion/monero), network exfiltration. The type guess in `profile` and the Behavior tab now names the variant.

## v1 beta 74 (false positives: see why, mark known-good)
- GUI pill and `--version` read "v1 beta 74".
- `don FILE why`: every number behind the verdicts in one report (each matched rule with weight, severity and matched strings; API capability contributions; packing reasons; type guess evidence).
- `don FILE known-good --add|--remove|--list [--note TEXT]` marks this exact file (by sha256) as known-good; `--ignore-rule NAME` / `--unignore-rule NAME` stops a noisy rule from counting in verdict totals. Stored in known_good.txt next to don.conf. Nothing is hidden: findings stay visible and are flagged.
- GUI: header shows a green "known-good (you, DATE)" pill for marked files and "(N ignored)" on the rules pill.

## v1 beta 73 (classification: what is it?)
- GUI pill and `--version` read "v1 beta 73".
- New `don FILE profile [--emulate]` and a "What is it?" card in the Behavior tab: heuristic type guess (ransomware-like, stealer-like, injector/loader-like, keylogger-like, downloader/dropper-like, remote shell-like, miner-like, credential dumper-like, or "ordinary program") with the evidence for every call, family/tool marker strings (word-boundary matched, confidence raised only when the behavior class agrees), and plain answers for what it does, how it encrypts, where it writes, network and persistence. Everything is labeled heuristic. `--emulate` adds the fake-environment trace (skipped with a note on 32-bit files).
- Checked against real benign files first: PuTTY (32-bit) now classifies as an ordinary program; the first draft's false hits (substring "send"/"connect"/"decrypt"/"shadow", "emotet" inside CreateRemoteThread) were fixed and are covered by tests.
- New fixture tests/fixtures/lookalike-locker.exe (benign teaching lookalike: ransom-note strings, crypto constants, injection imports; does nothing).

## v1 beta 72 (emulation coverage + English audit)
- GUI pill and `--version` read "v1 beta 72".
- Emulator: CRT startup and locale stubs found by running real compiler output (GetFileType, SetHandleCount, IsValidCodePage, GetEnvironmentStrings A/W, FreeEnvironmentStrings, InitializeSListHead, GetStringType*, GetLocaleInfo*, LCMapString*, MultiByteToWideChar and WideCharToMultiByte with real conversion, default LCID calls, CorExitProcess stops the run). Fewer "coverage limit" stops on ordinary binaries.
- Language audit (requested): every GUI string, CLI output, report, README, CHANGELOG and error message was scanned; all project text is English. New guard test tests/english_only.rs fails the build if Arabic, Hebrew, Cyrillic, CJK or similar text appears (script_deobf.rs is exempt: it holds kaomoji/percent-encoding detection patterns and test data, not UI text).

## v1 beta 71 (Sandbox API timeline)
- GUI pill and `--version` read "v1 beta 71".
- Sandbox tab API trace: every call is tagged with a colored category (file, registry, network, process, memory, crypto, service, evasion, other), with category filter buttons, a text filter, and a "showing N of M" counter.

## v1 beta 70 (dynamic complete)
- GUI pill and `--version` read "v1 beta 70". This build finishes the dynamic work: all three layers (A CAPE, B emulation, C isolated-VM hand-off) are shipped, documented and covered end-to-end by tests.
- Sandbox tab: new coverage line in the Outcome card (API calls across N DLLs, file/registry/network/mutex/process counts, unsupported coverage limits, behavior chains) so emulation depth is visible at a glance.
- Dynamic tab: result card now shows malware config families and TTPs when the CAPE report has them, plus a "copy summary" button (one-paragraph clipboard summary of task, score, signatures, counts).
- New end-to-end test (tests/dynamic_e2e.rs): emulate -> vm-handoff refusal without confirmation -> confirmed hand-off package with manifest -> vm-correlate -> report --vm-artifacts folding into the verdict.
- README rewritten: "Dynamic analysis: three safe layers (phases A, B, C)" documents every command, GUI location, and the verdict folding rules.

## v1 beta 69
- GUI pill and `--version` read "v1 beta 69".
- App icon (requested): a stylized EXE file sheet under a cyan crosshair with a red kill-dot and blade slash, on Don's dark premium rounded square. Shipped as assets/icon.png (256x256) and assets/icon.ico (16-256 multi-size) in the package.
  - Embedded in the Windows .exe resources via build.rs + don.rc (embed-resource crate; uses mingw windres on Windows-gnu builds - always present in a mingw-w64 toolchain). NOTE: sandbox has no windres/linker, so exe-embedding is build-verified only up to the build script; it activates on a real Windows build.
  - Window icon set via eframe viewport icon; GUI header wordmark now shows the icon (texture loaded from embedded raw RGBA, no runtime decoder needed).

## v1 beta 68
- GUI pill and `--version` read "v1 beta 68".
- Reports now FOLD dynamic evidence into the verdict: `verdict::add_dynamic_reasons` adds weighted, source-labeled reasons from a CAPE run ("dynamic (your CAPE server): ...") and from an isolated-VM correlation ("dynamic (your isolated VM): ..."). Dynamic evidence alone can lift the verdict at most to "suspicious" (+6 points cap) - the top band still requires static signals to agree. New `report --vm-artifacts DIR` flag: correlates the VM run and adds an "Isolated-VM run correlation" section to --html/--md output and a `vm_correlation` block to --json-file output.

## v1 beta 67
- GUI pill and `--version` read "v1 beta 67".
- Emulation: behavior-chain detection. After the run, Don scans the fake-API trace for multi-step patterns and reports them as named chains: INJECTION CHAIN (open/allocate -> write -> execute in another process, with the ordered step list), PROCESS HOLLOWING (create + NtUnmapViewOfSection + write), SERVICE PERSISTENCE (SCM opened + service created/started), and DOWNLOAD-AND-RUN (download API followed by a process launch). Shown in `don emulate` text output, in the JSON report (new `chains` field), and in the GUI Sandbox tab as its own card. All steps stay fake and logged; the chains only group what the program tried to do.
- Also fixed six literal NUL bytes in a beta 63 test (now \0 escapes) so the source reads as plain text to standard tools.

## v1 beta 66
- GUI pill and `--version` read "v1 beta 66".
- GUI panel for phase C: new "VM hand-off" tab in the Runtime group. Shows the safety checklist, requires ticking "Every point above is true for my VM right now" before the Build button enables, and clears the tick after each build so every hand-off is explicitly confirmed again. Builds the same package as `don vm-handoff` (sample.bin + MANIFEST.sha256 + README.txt next to the open file). Below, a folder picker runs `vm-correlate` on exported VM artifacts and shows the correlation (confirmed / dynamic-only / not observed / dropped files) right in the tab.

## v1 beta 65
- GUI pill and `--version` read "v1 beta 65".
- Dynamic phase C part 2: `don vm-correlate <FILE> --artifacts DIR` lines up an isolated-VM run's exports with the static analysis. Reads Process Monitor CSV exports (file/registry/process operations), Regshot comparison files, and hashes dropped files (read-only, nothing executed). Reports: static findings confirmed by the run (imported DLLs seen loaded, import families matching dynamic behavior, string paths/keys actually touched), dynamic-only observations (touched paths/keys absent from the sample's strings), and static strings the run never touched. Completes the phase C loop: hand-off package out (beta 64), observations back in (65).
- New module src/vmcorr.rs with unit tests (ProcMon CSV parsing incl. quoted fields, Regshot keys) and CLI integration tests in tests/vmcorr.rs.

## v1 beta 64
- GUI pill and `--version` read "v1 beta 64".
- Dynamic phase C: `don vm-handoff <FILE> --i-have-an-isolated-offline-vm` builds a hand-off package for the analyst's OWN isolated VM: the sample renamed to sample.bin (not double-click executable), MANIFEST.sha256 for in-VM verification, and a README checklist (isolated VM you control, network OFF, snapshot before/after, you run it yourself inside the VM only). The explicit confirmation flag is required every single run; without it the command prints the checklist and refuses. Don never starts, drives, or connects to any VM and never runs the sample anywhere.
- New module src/vmhandoff.rs with unit tests (refusal writes nothing; confirmed package copies bytes exactly with matching hash) and CLI integration tests in tests/vmhandoff.rs.

## v1 beta 63
- GUI pill and `--version` read "v1 beta 63".
- Dynamic phase B (emulation depth): new fake API stubs in the safe emulator: WinExec, URLDownloadToFile(A/W), InternetOpenUrl(A/W), OpenSCManager(A/W), CreateService(A/W), StartService(A/W), OpenService(A/W), ControlService, DeleteService(A/W), GetUserName/ComputerName already existed, language-ID family (GetSystemDefaultLangID and friends answer en-US), FindWindow(A/W), classic CryptoAPI + BCrypt families (fake handles, logged), NtQueryInformationProcess (anti-debug probe answered not-debugged), CreateDirectory(A/W), MoveFileEx(A/W). Everything stays interpreted and fake: nothing real executes, downloads, or changes any file or service; every call is logged with intent.
- New unit test beta63_stubs_log_intent_and_stay_fake proves the new stubs log intent, answer convincingly, and never fall through to unsupported.

## v1 beta 62
- GUI pill and `--version` read "v1 beta 62".
- Dynamic phase A: the CAPE client (submit -> poll -> fetch report -> summarize) is now covered by tests/cape_mock.rs, an integration test that runs a tiny local mock CAPE server (std::net only, no real server, no real sample) and checks the full flow, multipart upload shape, auth-refused error message, and report handling.

## v1 beta 61
- GUI pill and `--version` read "v1 beta 61".
- New GUI group "CLI" with a "CLI commands" tab: every don command listed by category with a one-click copy button. The full command is copied with the currently open file filled in (or FILE when nothing is open). Works with no file open and with any file type.
- Command reference lives in src/cli_ref.rs (single table, unit-tested: unique names, valid categories, core commands present).

## v1 beta 60 (V1 milestone)
- GUI pill and `--version` read "v1 beta 60".
- README command table updated: `similar`, `xstrings`, `yara-export` and `rules` are documented as working on any file type.
- Milestone build: the any-file routing series (betas 51-59) is complete - every command that only needs raw bytes (carve, strings, hashes, entropy, net, ioc, case, yara, yara-export, rules, xstrings, similar, decompile, py, deobf, triage) works on any file type; structurally PE-only commands say so clearly and point at triage.

## v1 beta 59
- GUI pill and `--version` read "v1 beta 59".
- Triage "next steps" for non-PE files now also suggest `rules` and `yara-export`, which both work on any file since betas 55/57.
- New test: triage_suggests_universal_commands in tests/nonpe_cmds.rs.

## v1 beta 58
- GUI pill and `--version` read "v1 beta 58".
- `xstrings` and `similar` now work on any file, not just PE (both only ever needed raw bytes; they were stuck behind the PE gate).
- New test: xstrings_and_similar_work_on_non_pe in tests/nonpe_cmds.rs.

## v1 beta 57
- GUI pill and `--version` read "v1 beta 57".
- `rules` now works on any file, not just PE: on non-PE files the rule engine runs with PE-aware conditions (pe.imports, pe.number_of_sections) simply not applying, instead of erroring. `--list` also works on non-PE files now.
- New test: rules_work_on_non_pe in tests/nonpe_cmds.rs.

## v1 beta 56
- GUI pill and CLI agree on the version: `don --version` now prints "don v1 beta 56" (was the stale crate version "0.2.0").
- New test: version_flag_matches_beta in tests/nonpe_cmds.rs.

## v1 beta 55
- GUI pill reads "v1 beta 55".
- `yara-export` now works on any file, not just PE: on non-PE files it falls back to the generic strings/hashes rule generator (the same engine `yara` uses) instead of erroring.
- New test: yara_export_works_on_non_pe in tests/nonpe_cmds.rs.

## v1 beta 54
- GUI pill reads "v1 beta 54".
- CLI: a PE-only command (sections, imports, disasm, ...) on a non-PE file no longer prints a bare parser error. It says what the file actually is and points at `don FILE triage`, which works on any file type.
- New test: pe_only_command_on_non_pe_suggests_triage in tests/nonpe_cmds.rs.

## v1 beta 53
- GUI pill reads "v1 beta 53".
- GUI: opening a non-PE file the scanner set does not cover (image, archive, disc image, unknown blob) no longer shows a raw "not a valid PE file" error. The main window now shows that file's triage as a report card: type, score, reasons with meanings, matching the CLI's `don FILE triage`.
- The report header reads "Non-PE file (triage)" for those files, and the script-only decode-layer line and pseudo-Java card are hidden there.
- New test: tests/gui_triage_report.rs (triage-to-report parsing).

## v1 beta 52
- GUI pill reads "v1 beta 52".
- Routing fix: an explicit `carve`, `strings`, `hashes`, `entropy` or `net` now runs on ANY non-PE file, including binaries that look script-like (zero-padded blobs, disc images); before, the script scan swallowed those commands.
- Running `don FILE` with no command on an unknown non-PE file now shows triage instead of the "not a valid PE file" error.
- The script heuristic no longer mistakes zero-filled heads (disc images, padded blobs) for UTF-16 text.
- New tests: tests/routing52.rs (2).

## v1 beta 51
- GUI pill reads "v1 beta 51".
- Non-PE files (archives, images, disc images, unknown blobs) no longer error with "not a valid PE file" on the byte-based commands: `carve`, `strings`, `hashes`, `entropy` and `net` now run on the raw bytes, matching what `triage` suggests in its next steps.
- `entropy` on PE files is unchanged (section names still attached); on other files the regions print without a section column.
- New tests: tests/nonpe_cmds.rs (2).

## v1 beta 50
- The GUI Batch triage window has a "min score" box: only files at or above that score stay in the table, and Save CSV / Save Markdown write the filtered rows. Same numbers as `triage --min-score` on the command line.
- GUI pill reads "v1 beta 50".

## v1 beta 49
- The GUI Triage window has a "Save Markdown..." button next to Save JSON: it saves the summary as a .md report (field table, reasons, next steps, meanings when explain is on). The Batch triage window has the same button, saving the table as a Markdown report.
- GUI pill reads "v1 beta 49".

## v1 beta 48
- `triage --markdown` prints the result as a Markdown report: a field table, the top reasons (with meanings when `--explain` is on) and the next commands in a code block. On a folder it prints a Markdown table with the same rows as the CSV, and it works with `--min-score` and `-r`. Ready to paste into notes, a ticket or a chat.
- GUI pill reads "v1 beta 48".

## v1 beta 47
- Folder `triage` takes `--min-score N`: only files whose score is at least N are shown. Works with the plain table (the header says how many were hidden), with `--csv` and with `--json` (which also gains `total`, `shown` and `min_score` fields). Works with `-r`.
- GUI pill reads "v1 beta 47".

## v1 beta 46
- `--explain` (CLI and GUI) now also covers Windows program reasons: tiny import table, UPX sections, run-key autostart, process injection, hidden PowerShell, debugger/VM/sandbox checks, timing checks, dynamic API resolution, API hash loops, loader-list walk, Metasploit pattern. Packer lines are covered too.
- GUI pill reads "v1 beta 46".

## v1 beta 45
- The GUI Triage window has a "Save JSON..." button (next to explain): it saves the summary as JSON, same content as `triage --json`, with meanings when explain is on.
- Seven more reasons get a "meaning" line (downloader shape, launcher names, obfuscated code, manifest attribute, exfiltration, class file with wrong extension, remote icon path).
- GUI pill reads "v1 beta 45".

## v1 beta 44
- `don FOLDER triage --json` prints one JSON object per file (highest score first): file, type, verdict_level, score, sha256 and reasons. Works with `-r` and `--explain`.
- GUI pill reads "v1 beta 44".

## v1 beta 43
- `don FILE triage --json` prints the triage summary as JSON (fields, verdict level, score, reasons with severity, next steps). With `--explain` each known reason also carries a "meaning". It is built from the same text as the normal output. Programs use rules verdict and score from the rules line.
- GUI pill reads "v1 beta 43".

## v1 beta 42
- The GUI Triage window has an "explain" checkbox: it adds the same plain-language "meaning" lines as `triage --explain`. Copy and Save follow what is shown. Two more meanings (XMLHTTP, EncodedCommand).
- GUI pill reads "v1 beta 42".

## v1 beta 41
- `don FILE triage --explain` adds a plain-language "meaning" line under each reason it knows (double extension, hidden data after an image, UPX, writable+executable memory, PDF launch/JS, shortcut targets, remote templates, and more). Unknown reasons get no line. The default output is unchanged.
- Coverage on the prepared sample set: 34 of the 51 high/warn reasons get a meaning line.
- GUI pill reads "v1 beta 41".

## v1 beta 40
- Triage understands macOS/iOS Mach-O files (single and universal): CPU, file kind, segments, code signature, UPX marker, writable+executable segments, LaunchAgent/LaunchDaemon and quarantine strings, shell/script helper names. Nothing is run. Universal binaries are told apart from Java classes (same first bytes).
- Swept 11 real Mach-O files (Go test data and a CMake launcher): all CLEAN-LOOKING after two rules were tuned (object files are not judged on signature, the legacy __IMPORT segment is not flagged, missing signature is info only). The same file with persistence and helper strings appended: SUSPICIOUS.
- GUI pill reads "v1 beta 40".

## v1 beta 39
- Image triage also covers ICO icons (the offsets and sizes in the icon directory mark the real end), so data glued after an icon is flagged. README format list updated.
- Swept every real .ico file under /usr and /opt: all CLEAN-LOOKING. The same icons with a ZIP appended: HIGH.
- Fixed a crash: a percent sign right before a non-ASCII character in text-like data could stop the percent-escape decoder (found on a real favicon.ico).
- GUI pill reads "v1 beta 39".

## v1 beta 38
- Image triage also covers BMP and WebP (the size stored in the header marks the real end), so data glued after them is flagged like for PNG/JPEG/GIF. README format list updated.
- Checked with real files written by an image library (BMP, WebP, GIF, JPEG): all CLEAN-LOOKING; the same files with a ZIP appended: all HIGH 60. There are no BMP/WebP files on the build machine, so no sweep over real-world ones.
- GUI pill reads "v1 beta 38".

## v1 beta 37
- Triage image check now covers GIF files too: it walks the GIF blocks to the real trailer and looks at anything stored after it (hidden PE, ZIP/RAR/7z, script text). Same rules as PNG/JPEG.
- Checked on 91 real GIF files on the build machine: 90 CLEAN-LOOKING and 1 LOW. The LOW one (easygui python_and_check_logo.gif) really has 21312 bytes after its first trailer (verified by walking the blocks by hand), so it is a genuine oddity, not a parser error.
- GUI pill reads "v1 beta 37".

## v1 beta 36
- README: new "Triage" section and a `triage` row in the command table. It lists every format triage understands, the folder options (`-r`, `--csv`, GUI checkbox and Save CSV) and the honest limits. No code change besides the version pill.
- GUI pill reads "v1 beta 36".

## v1 beta 35
- GUI: the Batch triage window has an "include sub-folders" checkbox. Ticking it re-runs the table over sub-folders (depth 8, at most 5000 files); Save CSV follows the same setting. Same limits as `triage -r` on the command line.
- GUI pill reads "v1 beta 35".

## v1 beta 34
- `don FOLDER triage -r` (or `--recursive`) walks sub-folders too: depth 8, at most 5000 files, symlinks skipped. Rows show the relative path (sub/deeper/file.pdf). Works with `--csv`. Without the flag nothing changes; the GUI Folder button stays non-recursive.
- GUI pill reads "v1 beta 34".

## v1 beta 33
- GUI: the Batch triage window (Folder button) has a "Save CSV..." button that writes the table as a .csv (file, type, verdict, score, sha256) for Excel. The window is wider for batch results so rows no longer wrap.
- Test hook: env DON_BATCH_DIR opens the batch window for a folder at start (used for screenshots).
- GUI pill reads "v1 beta 33".

## v1 beta 32
- `don FOLDER triage --csv` prints the batch triage as CSV (file, type, verdict, score, sha256), highest score first, ready for Excel. Names with commas are quoted. Static only.
- Note: embedded single-byte-XOR PE detection in unknown files works when the PE has the normal DOS stub text (checked with a real PE XOR-encoded at an offset). Tiny hand-made PEs without the stub text are not found.
- GUI pill reads "v1 beta 32".

## v1 beta 31
- Triage of unknown file types is no longer a dead end. It now shows entropy and looks for embedded Windows programs and other embedded file headers. An unknown blob with a hidden PE inside scores SUSPICIOUS; everything else stays "cannot judge from structure".
- Checked on 148 real unknown-type files (fonts, audio, databases, icons, data files) on the build machine: none flagged.
- GUI pill reads "v1 beta 31".

## v1 beta 30
- Triage understands PNG and JPEG images and looks for data stored after the image really ends (PNG: after the IEND chunk, JPEG: after the last end marker). Flags hidden PE programs, ZIP/RAR/7z archives and script text after the image. A plain image stays clean-looking. The image is never opened or decoded.
- Checked on 1500 real PNG and 38 real JPEG files on the build machine: all CLEAN-LOOKING. A PNG with a ZIP appended (made by hand) scores HIGH 60.
- GUI pill reads "v1 beta 30".

## v1 beta 29
- Triage understands Linux ELF files (before: "unknown"). Shows type, CPU, segments, sections, interpreter. Flags UPX marker, missing section headers, writable+executable segments, ptrace, and persistence-style strings (ld.so.preload, authorized_keys, cron). Network plus exec imports are shown as info only. Nothing is executed.
- Checked on 275 real ELF files on the build machine: 274 CLEAN-LOOKING, 1 LOW (the bat program contains words like crontab in its text). Tool help text in git/bat can mention such words, so a persistence-string hit is a lead, not proof.
- GUI pill reads "v1 beta 29".

## v1 beta 28
- PDF triage now inflates FlateDecode streams in memory (object streams included, capped at 300 streams, 4 MB each) and scans the result too, so keywords hidden in compressed objects are found. The triage shows how many streams were scanned. Re-checked on 60 real PDFs on the build machine: all still CLEAN-LOOKING.
- GUI pill reads "v1 beta 28".

## v1 beta 27
- Triage understands PDF files (before, they fell through to "script / text"). pdfid-style keyword counts: /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /URI, /RichMedia, /XFA. Flags Launch actions, JavaScript that runs on open, embedded files, and risky keywords hidden with #hex escapes. Nothing is rendered or run. Objects inside compressed /ObjStm streams are not scanned (the report says so).
- Checked against 60 real PDFs on the build machine: all CLEAN-LOOKING. The first version flagged ordinary #20 font names on 31 of them; that was fixed before this build.
- GUI pill reads "v1 beta 27".

## v1 beta 26
- Triage recognises RAR, 7-Zip, CAB, gzip, bzip2 and xz containers by their header (before, they fell through to "script / text" and showed CLEAN-LOOKING). The archive is not unpacked. Names stored in clear (RAR) are scanned for runnable files and double extensions like invoice.pdf.exe. Verdict is UNKNOWN when nothing can be seen. Checked on 80 real gzip files on the build machine: all UNKNOWN, no false hits.
- GUI pill reads "v1 beta 26".

## v1 beta 25
- Added a regression test that checks every triage label (wsf, sct, iqy, batch, HTML, url, RTF). No behaviour change.
- GUI pill reads "v1 beta 25".

## v1 beta 24
- Triage names more Windows script types: Windows Script File (.wsf), scriptlet (.sct), batch file, and Excel web query (.iqy). A web query that points at a remote URL is flagged (it makes Excel fetch data on open). A .wsf or .sct no longer shows up as "HTML page".
- GUI pill reads "v1 beta 24".

## v1 beta 23
- Triage checks .reg files: Defender switched off, Image File Execution Options debugger hijack, and Run/RunOnce entries that start a program from a user-writable folder (Users\Public, AppData, Temp). An ordinary settings .reg stays clean-looking.
- GUI pill reads "v1 beta 23".

## v1 beta 22
- Triage understands Internet shortcuts (.url): flags targets on network shares (file:// or UNC), runnable targets (exe, script) and remote icon paths. A plain https shortcut stays LOW. Registry (.reg) files get their own label.
- GUI pill reads "v1 beta 22".

## v1 beta 21
- Triage labels RTF files as "RTF document" instead of "Office document" (same checks: Equation Editor, embedded objects).
- GUI pill reads "v1 beta 21".

## v1 beta 20
- HTML smuggling check is stricter: besides building a file from encoded data and forcing a download, the saved file name must be a risky type (exe, iso, zip, js, lnk and similar). A big benign viewer page that used to hit now stays clean. Checked on 120+ HTML files on the build machine with 0 hits.
- GUI pill reads "v1 beta 20".

## v1 beta 19
- Triage names HTA applications and HTML pages, and flags HTML smuggling (a page that builds a file from encoded data in the browser and forces a download). Plain pages stay clean-looking. Nothing is opened or run.
- GUI pill reads "v1 beta 19".

## v1 beta 18
- Triage understands ISO disc images (ISO 9660): volume label, file count, runnable/script files, double extensions like invoice.pdf.exe and hidden runnable files. The image is only parsed as bytes, never mounted, extracted or run. Joliet (long Unicode names) is not read, so names come from the primary 8.3-style tree.
- GUI pill reads "v1 beta 18".

## v1 beta 17
- Triage understands OneNote (.one) notebooks, a common malware delivery format: finds the embedded files stored in the notebook (using the documented FileDataStoreObject marker), names their type from the first bytes (executable, shortcut, HTA/script, archive, image) and flags risky ones. Embedded files are only looked at, never extracted or run.
- GUI pill reads "v1 beta 17".

## v1 beta 16
- GUI: Recent menu in the header lists the last 10 opened files (newest first); click one to reopen it. Stored in a small text file: %APPDATA%\don\recent.txt on Windows, ~/.config/don/recent.txt elsewhere (DON_RECENT_FILE overrides). Only paths are stored.
- GUI pill reads "v1 beta 16".

## v1 beta 15
- Triage understands Windows shortcut (.lnk) files: flags launcher tools (powershell, cmd, mshta, wscript, rundll32, regsvr32, certutil, bitsadmin ...), hidden-window / no-profile / encoded flags, URLs, very long strings and oversized shortcuts. The shortcut is read as bytes and never opened.
- GUI pill reads "v1 beta 15".

## v1 beta 14
- Triage understands plain ZIP archives (not Office, Java or APK): entry count and unpacked size, runnable/script entries, double extensions like invoice.pdf.exe, password-protected entries and nested archives. Entries are only counted, never run.
- GUI pill reads "v1 beta 14".

## v1 beta 13
- Triage (all file types) adds an "indicators" line before the reasons: counts of URLs, IPs, domains, emails and config values found, with a pointer to `ioc`. Email counts here skip SSH algorithm names such as chacha20-poly1305@openssh.com (the full `ioc` output still lists them).
- GUI pill reads "v1 beta 13".

## v1 beta 12
- GUI Triage window colours its lines: red for high-severity items and high verdicts, amber for warnings, low scores and unsigned files, green for clean verdicts. Long texts (over 200 lines, such as recovered source) stay plain for speed.
- GUI pill reads "v1 beta 12".

## v1 beta 11
- Triage for scripts, Office, Java and APK files adds a "findings" line: counts of high / warn / info findings and how many encoded layers were decoded.
- GUI pill reads "v1 beta 11".

## v1 beta 10
- PE triage adds a "version" line: company, product and original filename from the version resource, "no version resource" when absent, and a note only when the FileVersion text names a different number than the binary version (trailing .0 ignored).
- GUI pill reads "v1 beta 10".

## v1 beta 9
- PE triage adds a "built" line (compile timestamp: zero, future, pre-2000 or plausible; .NET deterministic-build timestamps are explained, not called forged), an "entry" line (which section holds the entry point, flagged when it is not a usual code section, is writable or lies outside every section) and a "sections" line for empty or unprintable section names.
- GUI pill reads "v1 beta 9".

## v1 beta 8
- Triage / Source / Batch window: filter box that shows only the lines containing your text (case-insensitive) with a match count. Copy and Save still use the full text.
- GUI pill reads "v1 beta 8".

## v1 beta 7
- GUI: Source button (Java decompile, Python bytecode report or .NET IL) opens the recovered code in a window with Copy/Save. Shown only for files that have one.
- Header: filename no longer overlaps the verdict pills now that the header has more buttons.
- GUI pill reads "v1 beta 7".

## v1 beta 6
- GUI: Case button (saves the case folder: IOC, STIX, YARA, summary, report.html, recovered source; the sample is not copied).
- GUI: Folder button (batch triage of a folder, shown in the Triage window with Copy/Save).
- GUI pill reads "v1 beta 6".

## v1 beta 5
- New batch triage: `don FOLDER triage` prints one row per file (type, verdict), highest score first. Not recursive, files over 64 MB skipped, nothing is run.
- Fix: the "int 2Dh debugger trick" check no longer fires on .NET assemblies and now needs the real anti-debug shape (int 2Dh followed by nop/int3), which removed a false positive on benign .NET DLLs.
- GUI pill reads "v1 beta 5".

## v1 beta 4
- Triage window: Copy and Save... buttons.
- PE triage adds signature state, import/export counts, TLS, overlay details, risky API groups and embedded-file count.
- GUI pill reads "v1 beta 4".

## v1 beta 3
- GUI: new Triage button in the header (any loaded file) that opens the one-screen triage summary in a window.
- GUI pill reads "v1 beta 3".

## v1 beta 2
- New `don FILE triage`: one-screen summary (type, hashes, verdict, top reasons, next commands) for PE, .NET, APK, Office, Java, Python, scripts and unknown files.
- `case` also writes report.html.
- GUI pill reads "v1 beta 2".

## v1 beta
- GUI version pill reads "v1 beta".
- Rules tab and `don FILE rules` show matched string ids as $id.
- Includes everything from v52.

## v52
- Light and dark theme toggle (Settings tab, or DON_THEME=light).
- More script obfuscation checks: PowerShell -EncodedCommand and base64+IEX, binary/octal char codes, JS atob+eval, Function constructor, char-code loops, unescape, Python decode-then-exec, PyArmor, VBS Replace, batch for/call.
- New decoders: base64 text (UTF-16LE aware) and %xx percent escapes.
- Script score counts each finding kind once, URLs are capped together, decoded-layer notes no longer add points, PowerShell/batch-only checks are skipped for JavaScript-looking text.
- .NET IL: unit tests, parser cleanup.

## v51
- Java decompile: try/catch regions from the exception table and switch cases.
- New APK/DEX scanner (manifest permissions, API and combo findings, URLs, embedded payloads).
- New .NET IL listing and approximate pseudo-C# (`don FILE il [--raw]`, Structure > Compiler card in the GUI).
- New `don FILE case --out DIR` writes IOC json, STIX, YARA, summary and recovered source/layers (the sample is not copied).
- GUI header no longer overlaps the file name with the status pills.

## v50
- Evasion / persistence / injection detection (new `evasion.rs`, shown in `don FILE behavior` and the Behavior tab, each finding carries an ATT&CK id): direct x64 syscall stubs, WoW64 / Heaven's Gate, ROR13 API-hash loops, PEB loader walk, BeingDebugged / NtGlobalFlag / int 2D / trap flag, hypervisor CPUID, VMware backdoor, get-PC thunks, VM and analysis-tool strings, run keys / Winlogon / IFEO / AppInit / WMI / COM hijack / schtasks / services / boot, AMSI and ETW tampering, Defender and firewall disable, UAC bypass, log clearing, unhooking, credential dumping, inhibit-recovery, ransom notes and extension lists, wipers, early-bird APC, thread hijack, ghosting, doppelganging, callback shellcode, token theft, custom base64/32/58 alphabets, a combined ransomware-shape verdict.
- Crypto: AES Te/Td tables and AES-NI, SHA-1/512, Keccak, Blowfish, DES, RC5/6, Twofish, SM4, Camellia, RIPEMD, Poly1305, RC4 identity table, URL-safe base64, base32, PEM keys, RSA blobs, DPAPI and SystemFunction032/033 imports.
- Java source recovery: `don FILE decompile [--raw]` reads class constant pools and Code attributes, lists instructions and renders approximate Java. The Java GUI view has a Recovered source card.
- Python: `don FILE py [--raw]` lists PyInstaller archives (cookie, TOC, zlib entries), reads .pyc / marshal (3.6 to 3.13 layouts; opcode listing for 3.6 to 3.10) and renders pseudo-source plus suspicious-name findings with ATT&CK ids.
- Scripts: obfuscator detection (obfuscator.io `_0x`, packer, aaencode, jjencode, JSFuck, PowerShell tick / [char] / format / reversal / XOR / compressed / AES / Invoke-Obfuscation IEX hiding, VBS Chr / StrReverse / Execute, batch `%v:~n,m%` and carets) and layer-by-layer decoding (`don FILE deobf` prints the text of each layer, including base64 + deflate).
- Tests: 166 pass (new: java_dis, python_scan, script_deobf, evasion/crypto signatures).

## v49
- Java: JAR/WAR/ZIP and .class scanner (own ZIP reader + constant-pool parser, nothing loaded or run). Look-alike name mangling (iiiii/IIIII/lllll), short-name renaming, encrypted-looking string constants, string-decryptor shape, obfuscator markers, suspicious APIs (Runtime.exec, ProcessBuilder, defineClass, URLClassLoader, Cipher/SecretKeySpec, Robot, sockets, JNI), webhook strings, embedded PE/ELF/nested jars, hidden class files, high-entropy resources, zip-slip names, agent manifests, MITRE IDs, URL/IP IOCs. Checked on 26 real benign jars (all under 25/100).
- Office: OOXML / OLE / RTF scanner. VBA source recovered with MS-OVBA and scanned, auto-run macros, remote template injection, remote OLE links, DDE, embedded executables, Equation Editor RTF shape.
- GUI opens jar/class/doc/xls/rtf with the same two-pill header; new IOC, STIX and YARA export buttons.
- CLI: `don FILE ioc [--stix]`, `don FILE yara`. Script findings now map to MITRE ATT&CK. `batch` now includes Java, Office and script files.
- Tests: 154 pass.

## v48
- Anomalies tab: new checks for a resource that is 40%+ of the file (WannaCry: 94%) and for Microsoft version info on an unsigned file.
- Rules: Elastic Windows_* community rules are now warn (weight 35), not info. The Metasploit block_api signature hits putty, Calc, stage0 (not verified by disassembly).
- Strings tab no longer renders blank on Go files; stricter email detection (no "y@Wb.").
- Sections tab: wider name column, .zdebug*/.debug* not coloured as packed.
- Tests: 149 pass (Linux).

## v47
- GUI opens script/text files (HTA, VBS, JS, PowerShell, bat): a script view with two pills (rules + script scan) and every finding; file dialog has a Scripts filter.
- Glued URLs cut at the file extension ("favicon.icoinvalid" -> "favicon.ico"), in config-extract and the network scan.
- New "host suffix" indicator (".local" etc.: host name probably built at runtime) and rule reverse_shell_shape (cmd.exe /c + Winsock strings).
- Header pills no longer overlap; `don ... | head` no longer prints a panic message.
- Tests: rules downloader_then_execute (both imports needed), reverse_shell_shape, glued URL, host suffix.

## v46
- Header now shows two separate pills ("API capability" and "rules") so they cannot silently disagree; rules run automatically on load.
- Script/HTA/VBS/PowerShell/JS text files: `don FILE` now does a static text scan (URL-escape and base64 layers decoded up to 3 deep, download/exec/obfuscation indicators). CLI only; the GUI still expects a PE.
- Go: version string + pclntab header detection; giant string blobs are no longer printed as evidence; `.zdebug_*`/`.symtab` are not "packed payload".
- Generic MSVC prologue no longer names installers/SFX/packers (WannaCry showed 6 fake ones). Nim with 5+ `.nim` references is high confidence.
- URLs are found inside long strings (Go C2 URL); version-shaped IP noise is summarized.
- Tests: tests/v45_indicators.rs, tests/script_scan.rs, Go test (143 total).

## v45
- Fewer false positives (found by running on 13 public PMAT-labs training samples): weak EP-byte signatures and `.CRT`/`.bss`-style section names no longer report fake installers/packers; normal `.bss` is not a "packed payload"; Delphi markers are case-sensitive (putty no longer "Delphi"); Nim is high confidence with 2+ markers; decode preview skips debug/import/resource sections.
- New indicators: hard-coded URL, self-delete (ping + del), drop path in Public/ProgramData.
- New rules: downloader_then_execute, self_delete_via_ping, hidden_powershell_bypass.
- Samples are not shipped. Dynamic analysis still untested against a real CAPE server.

## v44
- Compiler/language detection rewritten around evidence tiers (src/compiler.rs). Tier 1 structure: CLR header (.NET), Rich header (MSVC link.exe), Delphi CODE+BSS sections. Tier 2 runtime markers: Go build ID, /rustc/ paths, rust_begin_unwind, PyInstaller/AutoIt/NSIS magic. Tier 3 weak clues (a linker version, one string, an import) can only give a "possibly ..." verdict with low confidence.
- A language verdict (Rust, Go, Delphi, .NET) no longer produces a second competing MSVC/MinGW verdict. The linker/CRT shows as a note: "toolchain: linked with the Microsoft toolchain (normal for Rust)".
- Rust: needs 2 distinct markers for high confidence; one marker = "possibly Rust" (low). Go: build ID or 2 markers. Delphi: CODE+BSS plus a marker, or 2 markers (a lone "Delphi"/"Borland" word no longer counts). AutoIt needs the AU3!EA06 magic (a lone "AutoIt" word no longer counts). NSIS needs "Nullsoft Install System"/"NSIS Error". PyInstaller no longer matches a bare "_MEI". Plain MSVC needs the Rich header or an MSVC runtime import; a linker version alone is only "possibly MSVC". MinGW needs 2 clues.
- If nothing reliable is found the answer is "unknown" (stripped, packed or unsupported toolchain), instead of a guess.
- Each detection has a `kind` (language / toolchain / unknown) in the JSON. Tests: `tests/compiler_audit.rs` (synthetic Rust, Go, Delphi, Python, AutoIt, NSIS, Nim, Zig, MinGW, MSVC, unknown, plus all fixtures).

## v43
- Export all functions: Code > Functions has an "Export all functions..." button (folder picker). Writes one `.c` per function, `all_functions.c` and `index.txt`. CLI: `don FILE pseudo --out DIR`. Up to 5000 functions; output is simplified pseudo-C, not original source.
- Fix: Rust programs were reported as .NET when the file merely contained the text "mscorlib" or imported/mentioned mscoree. .NET now needs a real CLR header (data directory 14 present with size >= 72). Tests: `tests/rust_not_dotnet.rs` (Rust-like file with those strings is Rust; a file with a CLR header is .NET). No real Rust-built Windows exe was available (no linker here), so the Rust case uses a fixture with Rust runtime strings.

## v42
- Static CAPE-style config extraction: `config-extract` and the Advanced tab card list mutexes, persistence keys, user agents, C2-like endpoints (Discord/Telegram/Pastebin/GitHub raw/ngrok), ip:port, PowerShell and command lines, recovery-inhibit commands, drop paths, wallet-like strings and base64 payloads. Pattern based, no per-family decoders. JSON field `static_config`.
- Dynamic analysis through a CAPEv2 server YOU host (`src/cape_client.rs`): mode Static (default) / Dynamic / Both (`--mode`, or Settings tab). `don FILE --yes dynamic` uploads, polls and prints signatures, behavior, network, dropped files. `--mode both --yes report --json-file x.json` merges a `dynamic` section into the JSON/HTML/Markdown report. New Dynamic tab (Runtime group) with an upload warning and a consent checkbox. Don never runs the file locally; the server runs it in its guest VM.
  - Honest limits: http:// only (no TLS code), written from CAPE's documented REST API (`/apiv2/tasks/create/file/`, `tasks/view`, `tasks/get/report/<id>/json/`, `Authorization: Token`), tested ONLY against a mock server (`tests/cape_mock.rs`), never against a real CAPE install. The token is stored in plain text in don.conf (or use DON_CAPE_TOKEN).

## v41
- Authenticode digest check: `cert` and the Advanced tab compare the PE hash (SHA-1/SHA-256/MD5) with the digest inside the PKCS#7 blob. Detects files modified after signing. Chain, RSA signature, timestamp and revocation are not verified.
- Embedded payload carving: `carve` finds PE, ZIP, RAR, 7z, CAB, gzip, ELF, OLE, PDF and LNK inside a file, plus single-byte-XOR encoded PEs. Reports offset, size, MD5, SHA-256; `--out DIR` writes decoded copies as `.bin` (never run). Shown in the Advanced tab and the JSON report.
- Batch: `don DIR batch --html-file out.html --baseline old.jsonl` writes an HTML table and marks each file new / changed / unchanged by SHA-256 (removed files are listed).
- Pseudo-C: an indirect `jmp [table+idx*8]` whose table is found in the same block now prints a `switch_jump(idx) { case N: goto loc_X; }` listing (pseudo-syntax, not real C cases). Verified only on a synthetic hand-built PE (none of the fixtures contains a jump table).
- `dotnet` command: CLR metadata streams, identifier names and hard-coded string literals. No IL decompile. Verified only on a synthetic metadata blob; no real .NET sample was available.
- JSON report now includes `dotnet`, `signature` and `embedded_payloads`.
- README shortened, history moved here. New tests: `tests/authenticode.rs`, `tests/carve.rs`, `tests/batch_report.rs`, `tests/switch_pseudo.rs`, dotnet unit tests.

## v40
Functions browser with pseudo-C, `.pdata` function seeding, API parameter annotations, rules engine precount (9.9 s to 0.04 s), false-positive fixes, JSON report.

## v36
- **Search all** tab (Data group): one box searches strings, imports, exports, functions, sections, network IOCs and findings of the loaded file; category filter; click a result to jump to its tab.
- Anomalies, Compiler, Resources, MITRE and Advanced tabs now use the same no-scroll 2-column layout as the other tabs.
- **JSON report**: `don FILE report --json-file out.json` (also a "JSON report" filter in the GUI's Export report dialog). Static facts only: hashes, verdict, capability score, sections, compiler, packers.

## v38
- Function recovery: x64 `.pdata` entries seed discovery (indirect-only functions such as vtable targets and callbacks are found); import stubs are named `thunk_<Api>` and tiny single-import functions `<Api>_wrapper`. Everything else stays `sub_<va>`.
- Pseudo-C: `&local` is kept in call arguments (was printed as the bare variable); an unused return value is no longer shown as `rax = f(..)`.
- Rules (YARA-style) engine: one pass over the file for all text/hex patterns instead of a scan per pattern. About 9.9 s -> 0.04 s on a 565 KB file with the bundled rules; output verified identical on all fixtures.
- Fewer false positives: plain `msvcrt.dll` is no longer MSVC evidence (MinGW links it too; a Rich header is required); GNU ld 2.10-2.99 is recognized as MinGW/GCC; decode-key hints skip `add/sub reg, small` pointer arithmetic and stack adjusts.
- `xstrings` (single-byte XOR scan) splits the 255 keys over CPU cores.
- **Functions tab** is now a browser: filter box and list on the left, pseudo-C of the selected function on the right (any function, not only the entry point), Copy button. The Pseudo-C tab shows the same view. Import thunks render as `return Api(/* tail call */)`.
- Pseudo-C annotates absolute addresses that point at strings: `rdx = 0x140011dc8; /* "Unable to find ..." */` (ASCII or UTF-16, 4+ chars, non-code sections only).
- Functions browser shows clickable "calls" / "called by" lists (direct calls only) for the selected function.
- Behavior: CPUID/RDTSC byte matches are ignored inside high-entropy (compressed) sections, and CPUID needs a preceding eax load (a packed 565 KB file used to report 6 "cpuid" hits).
- **Reversing quality (pseudo-C)**: argument-setup assignments that only feed a call are folded into the call (`rcx = &var_20; ... f(&var_20)` -> `f(&var_20)`); gotos to the very next label and unreferenced labels are dropped; register tracking now understands aliases (`cl`/`ecx`/`rcx`) and invalidates remembered values that mention an overwritten register (so `setne cl` before a call makes the first argument show `rcx` instead of a stale value).
- **Win32 API annotation**: calls to ~35 common APIs (VirtualAlloc/Protect, OpenProcess, CreateFile, WriteProcessMemory, CreateRemoteThread, LoadLibrary, GetProcAddress, CreateProcess, Internet*, socket calls, ...) get a trailing comment with parameter names and decoded flags, e.g. `/* flAllocationType=0x3000 = MEM_COMMIT|MEM_RESERVE, flProtect=0x40 = PAGE_EXECUTE_READWRITE */`. Values are only what the pseudo-C already shows; bare registers mean the value was not tracked.
- Absolute data-section accesses become named globals: `*(u32*)(0x1400153e0)` -> `g_u32_1400153e0` (code and unmapped addresses are left as they were).

## v1 (build 111, 2026-12-01) - release candidate
- Key storage hardened: Windows uses DPAPI (CryptProtectData per-user); other platforms keep a plaintext file and the UI now says so plainly. Applies to AI and VirusTotal keys; legacy plaintext key files migrate transparently.
- GUI: Settings gains an AI summary card - provider (OpenRouter/OpenAI-compatible/Anthropic/Gemini), exact model id (used verbatim, no fallback), optional endpoint, key save/forget, honest storage description, and a "summarize the open file" button that sends only the report text.
- docs/GUI-PARITY.md: full CLI-to-GUI parity audit (66 commands mapped, gaps listed).
- docs/COVERAGE.md: tested-coverage matrix for release qualification.
