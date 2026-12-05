# Packer capability matrix

What Don does for every family it names, read from the code, with the function that does it. Three levels, and the difference between them is the whole point: a decode gives an image whose code is in it, a structural repair gives an image whose entry point and imports are right and whose code is still packed, and a detection gives a name and a verdict.

## Decode: the code stream is decoded, the output is a structurally valid image

| family | what is decoded | function |
|---|---|---|
| UPX, including a scrambled PackHeader | NRV2B/2D/2E and LZMA, calltrick unfilter, section rebuild | `gpl::upx::unpack_pe`, `src/gpl/upx.rs:451`; external `upx -d` fallback at `src/unpack.rs:2905` |
| ASPack 2.1, 2.12, OTHER, 2.42 | legacy literal and back-reference block tables, decoded in place | `packrec::recover` → `recover_aspack_blocks`, `src/packrec.rs:334` and `:384`; codec `packrec::legacy_lz`, `src/packrec.rs:268` |
| MPRESS 2.12-2.19, LZMAT stub | LZMAT decode, E8/E9 fixup, import hints rebuilt into an IAT, OEP, relocations. Proven on a real file; the LZMA stub variants and 1.01-1.05 are unproven | `mpress::unpack_pe`, `src/mpress.rs:397` |
| VMProtect, compression mode | PACKER_INFO table, LZMA blocks written into a SizeOfImage-sized image | `vmp_static::unpack` → `unpack_at`, `src/vmp_static.rs` |
| VMProtect, sections from streams | sections only: no OEP, no import table, partial by construction | `vmprotect::recover`, `src/vmprotect.rs:120` |

MPRESS decodes a real MPRESS file. On `mpress-real.exe` (2.12-2.19, LZMAT stub) the static path restores the original entry point, rebuilds 92 imports in 2 modules and writes an image that re-parses, with real KERNEL32 console APIs in the import directory. The defect that hid this was two lines of arithmetic: the import-hints and OEP deltas in the fix stub are signed 32-bit values added to a section-relative base, and the decoder widened them before adding, so a negative delta became a large positive one and every real file died with "import hints outside unpacked content". What is proven is one real file of one stub family. The LZMA stub variants (0xB57, 0xB5A) and the 1.01-1.05 entries have no real sample and remain unproven, and the tests before this only ever ran a synthetic fixture built from the reference encoder.

PECompact does not decode at all.

Anyone reading this list should assume the reverse of what the two names suggest only if they check, because MPRESS and PECompact sit next to each other in most packer lists and their capability here is not the same.

## Entry point and imports only: structural repair, code sections still packed

| family | what is done | function |
|---|---|---|
| FSG, Petite, PECompact, NsPack, WinUpack, MEW, kkrunchy | OEP candidate and import table located and repaired, no codec, when the file allows it | `packrec::recover` with `decoded=false`, `src/packrec.rs:334`, through `find_oep` `:192` and `repair_imports` `:219` |

That row is a route, not a result, and the difference matters. Every one of those families enters the same function, which starts by reading the code at the header's `AddressOfEntryPoint`. When a packer writes a bogus entry point, that read fails before anything looks at a stub: the ASPack sample the packer work turned up carries `AddressOfEntryPoint` 0x9010b with the sections ending at 0x57000. On such a file the family is named and the recovery errors out.

Where the header entry point is real, the stub is read and `find_oep` looks for exactly two shapes in it: `push imm32; ret`, or a relative `jmp` whose target lands in a section that is executable, is not a known packed-storage section, and is not the stub's own section. A stub that transfers control any other way cannot be recovered by this layer at all.

Measured on the Petite sample in hand: its entry point 0x1810b is inside `.petite`, so the stub is read; the stub holds 39 relative jumps and none of them lands anywhere `valid_oep` accepts, and there is no `push imm32; ret` in the file whose target is inside a section. Petite therefore fails for a reason that relocating the stub cannot fix.

The output, when it succeeds, says so in those words: entry point and import table restored, code sections still packed, no public static codec ported for this packer yet.

## Detection only: a name and a verdict, nothing decoded

| family | what the reader gets | function |
|---|---|---|
| Themida / WinLicense | section facts and "no static recovery possible" | `unpack::protector_verdict` |
| Enigma, ASProtect, Obsidium | the same verdict path | `unpack::protector_verdict` |
| VMProtect, virtualisation variants | three-case verdict: entry replaced (the untouched section can be written out as `<file>.<section>.unchanged.bin`), section transformed, or cannot tell | `unpack::protector_verdict` and `unpack::unchanged_section` |
| everything else detected: Armadillo, SecuROM, PELock, SVKP, PKLITE, WWPack32, NeoLite, PESpin, PEBundle, RLPack, yoda's Protector and Crypter, and the .NET protectors ConfuserEx, .NET Reactor, Eazfuscator, Dotfuscator, SmartAssembly | the refusal "detected but has no public static unpack method" | `unpack_other`, `src/unpack.rs:3086` |

## Generic, no family name needed

`unpack --emu` runs the stub in Don's own interpreter, takes the first executed byte the stub wrote, dumps the live image and rebuilds a PE with a real import directory: `emu::Emu::run_and_dump`, `src/emu.rs:1364`, then `unpack::rebuild_iat`. Nothing is executed on the machine; the interpreter is fake.

## The shape of the problem

Detection covers 25 section-name signatures, 17 body markers and 3 entry-point stubs, about 32 distinct families. Four of them have a decoder, one of those four (VMProtect) decodes only in compression mode, and MPRESS decodes one real stub family out of several it claims. Seven are routed to entry-point-and-imports recovery, which succeeds only on a file whose header entry point is real and whose stub ends in one of two known transfer shapes - a route, not a result. Everything else is a name and a verdict.

## Two gaps

1. `src/aspack_lzx.rs` is an ASPack LZX decoder with two tests, and nothing calls it. `aspack_lzx_decompress` appears only in `tests/aspack_lzx.rs`; `src/lib.rs` declares the module and no other file references it. `aspack_identify` (`src/packrec.rs:321`) matches only the four legacy layouts, so a newer ASPack, the LZX generation, reports "no known recovery layout" while a decoder for its stream already sits in the tree. The codec is written and the wiring is missing, which makes it the cheapest real unpacker available.

2. The seven structural-only families are seven codecs nobody has ported, and they are not equal in difficulty: FSG and Petite are small LZ-style codecs, PECompact and NsPack are larger, kkrunchy is a byte-oriented context mixer with no published format description.
