# Packer capability matrix

What Don does for every family it names, read from the code, with the function that does it. Three levels, and the difference between them is the whole point: a decode gives an image whose code is in it, a structural repair gives an image whose entry point and imports are right and whose code is still packed, and a detection gives a name and a verdict.

## Decode: the code stream is decoded, the output is a structurally valid image

| family | what is decoded | function |
|---|---|---|
| UPX, including a scrambled PackHeader | NRV2B/2D/2E and LZMA, calltrick unfilter, section rebuild | `gpl::upx::unpack_pe`, `src/gpl/upx.rs:451`; external `upx -d` fallback at `src/unpack.rs:2905` |
| MPRESS 2.12-2.19, LZMAT stub | LZMAT decode, E8/E9 fixup, import hints rebuilt into an IAT, OEP, relocations. Proven on a real file; the LZMA stub variants and 1.01-1.05 are unproven | `mpress::unpack_pe`, `src/mpress.rs:397` |
| VMProtect, compression mode | PACKER_INFO table, LZMA blocks written into a SizeOfImage-sized image | `vmp_static::unpack` → `unpack_at`, `src/vmp_static.rs` |
| VMProtect, sections from streams | sections only: no OEP, no import table, partial by construction | `vmprotect::recover`, `src/vmprotect.rs:120` |

MPRESS decodes a real MPRESS file. On `mpress-real.exe` (2.12-2.19, LZMAT stub) the static path restores the original entry point, rebuilds 92 imports in 2 modules and writes an image that re-parses, with real KERNEL32 console APIs in the import directory. The defect that hid this was two lines of arithmetic: the import-hints and OEP deltas in the fix stub are signed 32-bit values added to a section-relative base, and the decoder widened them before adding, so a negative delta became a large positive one and every real file died with "import hints outside unpacked content". What is proven is one real file of one stub family. The LZMA stub variants (0xB57, 0xB5A) and the 1.01-1.05 entries have no real sample and remain unproven, and the tests before this only ever ran a synthetic fixture built from the reference encoder.

PECompact does not decode at all.

Anyone reading this list should assume the reverse of what the two names suggest only if they check, because MPRESS and PECompact sit next to each other in most packer lists and their capability here is not the same.

## FSG and MEW: the codec is ported and tested, and no path calls it yet

`src/fsg_unpack.rs` is a Rust port of the FSG stream decoder (ClamAV's
`cli_unfsg`, GPL-2.0, attributed in NOTICE). It decodes one FSG stream to the
size the stream declares, refuses a stream that would read or write outside its
buffers, and ends where the format's distance-zero marker is.

The same stream format is what MEW's stub compresses with: ClamAV keeps a second
copy of the loop for MEW (`unmew`), and the two differ only by a missing size
guard and by logging, so `unmew` is the same decoder under the name of the
family that uses it.

On a real file: `decode_pe` finds the stream by trying each start and keeping
the one that decodes cleanly, and reports where the stream sits, how long the
decoded block is, and how many `E8`/`E9` rel32 targets land inside it. On the FSG
2.0 packer packed with itself (`tests/fixtures/fsg20_fsg.exe`) the stream is at
file offset 0x6a0, the decoded block is 0xc000 bytes, it begins `2b db` - the
original code, not noise - and 1771 of its 1896 rel32 targets land inside the
block, 93%. On the FSG 2.0 distribution's own installer the stream is at 0x1650,
the block is 0x40000 bytes, it begins `2b db b8 e3 11 40 00 e8`, and 1307 of
1763 targets land inside, 74%.

`unpack` writes the image: the decoded block becomes the code section at the RVA
the packed code section had, the packer's other section is carried over with its
raw data, and the file re-parses. Both real files produce one - 71168 bytes, 2
sections, entry RVA 0x1000 for the packer; 345088 bytes for the installer.

Two things are placements and not recoveries, and the report says so on every
run: the entry point is the start of the decoded block, because the stub's own
transfer into it is not decoded; and the import directory the rebuilt header
points at is the one the packer left in its kept section, so the imports in the
rebuilt image are the stub's, not the original program's. Rebuilding the
original import table is the next step.

## What a decode has to look like before either codec calls it code

A stream can terminate where it says it does and still decode to the wrong
bytes, so both codecs now gate their output on `src/code_shape.rs` before
claiming anything. Two of the three checks there carry the weight:

| check | decoded FSG | decoded Petite | packed bytes they came from | gate |
|---|---|---|---|---|
| entropy, bits per byte | 4.86 | 6.69 | 7.84 and 7.98 | at most 7.40 |
| rel32 targets on an instruction boundary | 0.578 | 0.526 | 0.296 and 0.360 | at least 0.45 |
| share of the range a linear sweep covers | 0.985 | 0.999 | 0.979 and 0.968 | at least 0.90 |

The third row is why this is not a disassembly check: x86 decodes 96 to 99% of
random bytes as instructions, so coverage alone separates nothing and is kept
only as a floor against a truncated range. Entropy is the check that does the
work, because a decode that produced the input's own bytes keeps the input's
entropy, and the boundary rate is the second opinion. A wrong start of the FSG
stream, or a record walk over a file that is not Petite-packed, now comes back
as nothing rather than as bytes that happen to end where they were told.

## Petite: the sections decode, rebuild into a PE that re-parses, and `unpack` writes it

`src/petite_unpack.rs` is a Rust port of the inflate loop in ClamAV's
`petite_inflate2x_1to9` (GPL-2.0, attributed in NOTICE), plus a walk of the
stub's record table. The table sits at the last section's RVA plus 0x1b8 in
16-byte `(srva, size, thisrva, unused)` records and ends at a zero `srva`. A
record with bit 31 of `srva` set is a block that was stored rather than
compressed: `size` counts dwords and both runs are anchored at their end. Every
other record is a stream at `srva` that unpacks `size` bytes to `thisrva`. The
walk places the sections where the loader would put them, because those fields
are RVAs, and runs the codec over each compressed record in table order.

Measured on `petite_capa_2a7429d6.exe`: one stored block and three compressed
sections, at RVA 0x1000 (0x5f3be bytes), 0x61000 (0x12436) and 0x74000
(0x120c3). Of the 11598 `E8`/`E9` rel32 candidates in the decoded code section,
9147 land inside a decoded section, 78.9%. The decoded code section starts
`b8 6a da 45 00 e8 2b a2 01 00`, a `mov eax, imm32` followed by a call into the
section itself. That is the sections decoded, not the file: nothing rebuilds a
PE yet, the import table the stub leaves is not unmangled, and the original
entry point is still encrypted by the stub, so no entry point is recovered and
nothing here is a claim that the program is unpacked.

Two deliberate differences from the reference: a back distance below -1, which
the reference lets wrap through unsigned arithmetic into a huge length, is
refused; and a match that runs past the length its record declares copies only
the bytes that length still needs, where the reference writes the whole match
into the image.

The imports are not in the decoded data at all: a scan of the three decoded
sections for `IMAGE_IMPORT_DESCRIPTOR` arrays - 20-byte entries whose name field
points at a readable `*.dll` string - finds none, so the stub keeps the original
imports in its own form and builds the table at load time. That is a measured
absence, not an unfinished search.

`petite_unpack::rebuild` lays those decoded sections out at their own RVAs in
the original headers and drops the stub's section. On `petite_capa` the result
is 540672 bytes with three sections at 0x1000, 0x61000 and 0x74000, and it
re-parses. Because Petite keeps the original RVAs, the header's data directories
still point where they did, which FSG's rebuild cannot do; what the rebuilt image
does not have is imports - the stub keeps the original import array outside the
section table and rebuilds it at load time, and this decoder does not rebuild it,
so the image reports zero imports and a run of it would stop at its first import
call. `unpack` now takes this path for a file whose entry sits in its last
section (or that names a Petite section) and only when the table decodes and
containment is at least 70%, so a file that is not Petite-packed falls through
to the structural route instead.

The entry point is recovered on all three real Petite files, from the stub's own
first two instructions: `mov eax, <VA of the section the stub lives in>` then
`push <original entry VA>`. That push installs the original entry as the stub's
exception handler, which is where the stub returns once the sections are
decoded. Measured: `petite22_PETITE-08152370.exe` entry 0xda042 pushes 0x411c2b
(RVA 0x11c2b), `petite22_PETGUI-0f30df1f.exe` entry 0xe0042 pushes 0x4153f3 (RVA
0x153f3), and `petite_capa_2a7429d6.exe` entry 0x8f042 pushes 0x4730e1 (RVA
0x730e1). The reader in `src/packrec.rs` (`mov_eax_push_oep`, reached from
`find_oep_from`) fires only when three things hold: the first immediate names the
section the stub is in, the pushed value lands in a different section that comes
before it, and that section is executable code. The target is measured against
the section's claimed size rather than its file-backed size, because the original
entry sits in the part of the section the stub has not written yet - which is why
`valid_oep`, whose `offset` check wants file-backed bytes, refuses it.

The record table's own offset is read out of the stub rather than assumed: the
stub loads its base and points at the table with `lea edx, [eax + disp32]`, and
that displacement is 0x1b8 in the build the reference was written against and
0x178 in both Petite 2.2 samples. Every `lea r32, [r32 + disp32]` in the stub
section is a candidate, the reference's 0x1b8 is kept as the last one, and a
candidate is used only if the table it points at decodes. With that, all three
real files decode end to end and are written out: the two 2.2 samples at 86.2%
and 84.0% containment and the third at 89.6%, each rebuilt image re-parsing with
its entry point recovered from the stub's own instructions.

Getting there took three measurements, not a lowered gate. Containment was
counting a byte scan for `E8`/`E9`, so an immediate that happens to hold those
bytes counted as a call and the same decode measured 0.380 and 0.323 on the 2.2
samples where a decoded sweep gives 0.711 and 0.627; `code_shape::relative_targets`
is now what both the codec and the shape gate use. Each record claims the space
from its RVA to the end of the original section, so once a build splits one
section into several pieces those claims overlap and the lookup for the entry
point's RVA found the first piece, which has no file data there; the rebuild
clamps each piece to where the next one starts. And a piece that holds the
recovered entry point is now marked executable and named `.text` instead of
being demoted to data.

`petite_unpack::tail` still reads the reference's two magic words, and on these
builds they are not where the reference looks, so the codec's own rebuild keeps
its placement at the start of the decoded code section. The two files the codec
cannot decode at all are the ones this now serves: both 2.2 samples used to refuse
with "no verifiable original entry point" and now come back through the
structural route with the entry restored (and the sections still packed, which the
report says). Unifying the two - the codec's rebuild taking the same recovered
value - is the next step, so that all three files report a recovered entry rather
than two of them.

One correction worth recording, because it is what the real file showed: the
reference compares the inverted back distance against two constants cast to a
signed int, so they are thresholds at 928 and 16288 bytes, and each one the
distance passes adds a byte to the match length. Read as unsigned values both
are always passed, every match comes out up to two bytes too long, and the same
file decodes to 0.1% containment - noise that still terminates and still looks
like a decode until it is measured.

## PECompact, NsPack, WinUpack, kkrunchy: measured on real files, no codec yet

Four families arrived with samples on Dec 23, each the packer's own output on the
same Windows 7 Calculator, plus `ORIGINAL_not-packed_calc.exe`, the unpacked
calculator they were built from. Nothing has been decoded for any of them. What
is here is the measurement each codec needs before one line of it is written.

| file | sections (raw / virtual, entropy) | entry |
|---|---|---|
| `PECompact_pecompact_calc.exe` | `.text` 0x36a00 / 0xbf000, 8.00; `.rsrc` 0x17200 / 0x18000, 6.45; `.reloc` 0x200 / 0x200, 0.24 | 0x12d6c |
| `NsPack_nspack_calc.exe` | `nsp0` 0x169 / 0xbd000, 3.58; `nsp1` 0x4c1a9 / 0x4d74c, 7.71 | 0x101b, in the headers |
| `WinUpack_winupack_calc.exe` | `.Upack` 0 / 0xc3000, 0.00; `.rsrc` 0x4c0f3 / 0x54000, 7.72 | 0x10fe17 |
| `WinUpack_WinUpackE_039_selfpacked.exe` | three sections with garbage names, 0x1f0 / 0x12000, 0x6908 / 0xb000, 0x1f0 / 0x1000 | 0x1018 |
| `kkrunchy_kkrunchy_023a4_asm07.exe` | one section `kkrunchy`, 0xb200 / 0xc6c717, 7.99 | 0xbee6 |

The shapes say what each codec has to be given. NsPack's `nsp0` is the stub and
`nsp1` the stream, with the entry jumping out of the header into it. WinUpack
leaves `.Upack` with nothing on disk and puts its stream in the section after it,
which is the same shape FSG has and the reason FSG's routing test is worth
generalising rather than copying. kkrunchy declares one section whose virtual
size is a hundred times its raw size, so its stub has to be measured inside that
raw range, not at the end of the image. The two WinUpack files do not share a
shape, so a codec written for one of them proves nothing about the other.

PECompact 2 keeps a signature block at file offset 0x1e8, and it can be read
without decoding anything:

    0x1e8  "PEC2NO" + four zero bytes
    0x1f0  dword 0
    0x1f4  dword 0xe0000020, the characteristics of the section it compressed in place
    then, for each section it kept, 36 bytes: name (8), virtual size, virtual
    address, raw size, raw offset, three zero dwords, characteristics

On the sample that is exactly two records, `.rsrc` (0x18000, 0xc0000, 0x17200,
0x36e00, 0xe0000020) and `.reloc` (0x200, 0xd8000, 0x200, 0x4e000, 0xc0000040),
and the record after the last one starts on the next section name at 0x220,
which is what fixes the record at 36 bytes rather than a section header's 40.

The loader's entry, read with Don's own disassembler, is a structured-exception
trick and it says where the rest of the loader is:

    0x1012d6c  mov eax, 0x10d6fec        ; the handler it registers
    0x1012d71  push eax
    0x1012d72  push dword ptr fs:[0]
    0x1012d79  mov fs:[0], esp
    0x1012d80  xor eax, eax
    0x1012d82  mov [eax], ecx            ; a deliberate fault at address 0

The handler it registers is at RVA 0xd6fec, which is file offset 0x4ddec - inside
`.rsrc`'s raw data, at the end of it, in a section the file marks RWX. That is
where PECompact 2's loader lives, and its first instructions are a patched jump:

    0x10d6fec  mov eax, 0xf10d5d71
    0x10d6ff1  lea ecx, [eax+0x1000129e]
    0x10d6ff7  mov [ecx+1], eax
    0x10d6ffa  mov edx, [esp+4]          ; the exception pointers
    0x10d6ffe  mov edx, [edx+0xc]        ; the context record
    0x10d7001  mov byte ptr [edx], 0xe9  ; a jmp at the original entry point
    0x10d7004  add edx, 5
    0x10d7007  sub ecx, edx
    0x10d7009  mov [edx-4], ecx          ; its rel32
    0x10d700c  xor eax, eax
    0x10d700e  ret                      ; the thread resumes at the patched entry

The loader's first instruction is `mov eax, 0x12345678`, and that immediate is
the handler's other job: the same `mov [ecx+1], eax` writes the loader's real
base into it, so the constant in the file is a placeholder. With the handler's
value in it, `lea ebx, [eax+0x10001257]` resolves to image base plus 0xd6fc8,
and 0x24 bytes before the handler sits the loader's parameter block:

    +0x00  0x000d6354   the stream, RVA - file offset 0x4d154, in `.rsrc`
    +0x04  0x00001714   the stream's length, 5908 bytes
    +0x08  0x00000a18   2584
    +0x0c  0x000d6f1c   the decompressor, RVA - file offset 0x4dd1c
    +0x10  0x000d5f48   a table of RVAs the loader reads through
    +0x14  0x000d5f4c
    +0x18  0x01000000   the image base, which the loader adds to every RVA it uses
    +0x1c  0x000d5f40
    +0x20  0x000d5f44

The loader calls VirtualAlloc(0, 0x1714, 0x1000, 0x40) through the pointer at
+0x10 and then calls the routine at +0x0c with the stream and the buffer, so the
framing is `(stream, length, decompressor)` and nothing has to be guessed from
the file's layout.

The decompressor at 0xd6f1c is a bit-oriented LZ, read the same way: `mov dl,
0x80` with a bit routine that shifts the mask and reloads a byte when it wraps,
a literal copied by `movsb`, and lengths and distances assembled from the bit
stream. It is the same shape as the FSG and MEW loops already in the tree, which
is where the port will start from.

The port of that decompressor is in `src/pecompact_unpack.rs`, transcribed
branch by branch from the listing. Read from file 0x4d154 it decodes 5908 bytes
that match, byte for byte, the buffer an emulated run of the stub produced - and
the 2358 copies it makes match the stub's own 2358 copy operations one for one in
destination and length. Three bytes differ, at 0x924, and they are not the
decoder's: the loader writes the decompressor's RVA into +0x14 of the block it
copied out of the decoded buffer, and those three bytes are that write.

The emulated run was bounded at 70561 instructions - it stops as the loader calls
into the decoded buffer at +0xa18 - and it is a measuring instrument, not the
decoder: it is what caught the stream's true offset (0x4d154, in `.rsrc`, not the
0x35754 that `.text`'s mapping suggests) and it is what makes the 5908 bytes
checkable. The static path produces them on its own.

The code at +0xa18, read out of the decoded bytes with iced, is the second stage
and it starts by finding itself:

    0x5000a18  push ebx / edi / esi / ebp
    0x5000a1c  call 0x5000a21        ; a call to the next instruction, to get eip
    0x5000a21  pop ebp
    0x5000a22  sub ebp, 0x1000134c   ; ebp = where the blob was loaded
    0x5000a28  lea esi, [ebp+0x10001343]
    0x5000a2e  mov eax, [esi-4]      ; the blob's own length, stored four bytes before
    0x5000a31  add eax, 4
    0x5000a34  sub esi, eax          ; esi = the blob's header
    0x5000a37  mov ebx, esi
    0x5000a39  mov edx, [esi+8]      ; the image base
    0x5000a3c  mov esi, [esi+0x1c]
    0x5000a3f  add esi, edx
    0x5000a41  lea edi, [ebp+0x10001f2f]
    0x5000a47  lodsd / stosd, four times   ; copy 16 bytes of its own header
    0x5000a50  cmp dword [ebx+0x48], 1
    0x5000a54  je 0x5000a6b
    0x5000a56  mov esi, [ebx+0x44]     ; a 0x23-byte block it copies when the flag says so
    0x5000a5d  mov ecx, 0x23
    0x5000a69  rep movsb
    0x5000a6b  lea edi, [ebp+0x10001f1b]
    0x5000a73  add [edi], ebp          ; three pointers relocated by the load base
    0x5000a75  add [edi+4], ebp
    0x5000a78  add [edi+8], ebp
    0x5000a82  call 0x5000bcd
    0x5000a8f  mov ecx, [esi+0x2c]     ; a size
    0x5000a98  push 0x40 / 0x1000 / ecx / 0
    0x5000aa2  call [ebp+0x10001f37]   ; VirtualAlloc(0, size, 0x1000, 0x40)
    0x5000aaf  call 0x5000eaa
    0x5000ac3  call 0x5000e08
    0x5000ac9  call 0x5000d23

Three of the four helpers are now read, and they say what the second stage is:

- `0x5000bcd` rebuilds the imports. It walks the blob's own table, calls
  `LoadLibraryA` through the pointer at +0x10001f2f for each module, then
  `GetProcAddress` through +0x10001f33 for each name and stores the result into
  the IAT with `stosd`, moving on when a name pointer is zero and to the next
  module twelve bytes later.
- `0x5000d23` walks the section records in 0x1c-byte steps, checks the
  characteristics word at +0x10 for 0x200 and for 0x8, and rewrites `E8`/`E9`
  relative calls as it copies each section - the relocation pass.
- `0x5000e08` walks the same 0x1c-byte records with the allocation from the
  stage's own `VirtualAlloc` in hand, which is the copy of each section into the
  image it is building.

- `0x5000eaa` copies the records whose flag word at +0x10 has 0x10 into the image
  at the allocation, `[esi+8] - [esi+0x14]` bytes from `[esi] + base` - the
  stored sections, moved rather than decoded.

Two more of the stage's own routines are read:

- `0x5000c27` applies the PE base relocations, from the blocks the two 0x200
  records point at: a block RVA, then 16-bit entries where 0xFFFF continues the
  previous value, and an entry whose high four bits are 3 (HIGHLOW) adds the
  load delta at block base + (entry & 0xFFF).
- `0x50001138` walks a table at image base + the header's +0x34 (0x51afc on the
  sample) in 0x14-byte entries and calls `0x5000118e` once per entry with three
  pointers taken from +0, +0xc and +0x10 of the entry, which is the per-section
  decode call rather than another copy.

The blob is not only that code: it opens with an eight-byte header, then a `jmp`
at +8 to +0x86d, and the code there sizes a `VirtualAlloc` from a byte at
`[edi+4]` - `(byte % 9)` and `(byte % 5)` pick a shift, and the size is
`(0x300 << (a + b)) + 0x736` shifted left four - before calling the allocator
through the table at `[ebx+8]`. So there is a third stage behind the second, and
the sizes it asks for are not the section sizes the second stage used.

So the second stage is a section-by-section image builder with its own import
rebuild and rel32 relocation pass, and the blob's records, not the packed file's
section table, are what drive it.

The record is 0x1c bytes, read from the loop tail of all three helpers rather
than inferred: each one ends `add esi, 1Ch` (the copy helper advances `ebx`),
`dec ecx`, `jne`. The 0x50 in the walk is the header's own size - the step from
the header to the first record - not the per-record stride. That also settles
the arithmetic that did not add up before: the header is 0x50 bytes, the count
at +0x3c is 7, and 0x50 + 7 x 0x1c = 0x114, exactly the block the length field
at 0xa14 measures, so the table ends four bytes before the stage's own entry at
0xa18.

The fields are a data pointer at +0, a second pointer at +4, a size at +8, a
word of flags at +0x10 - 0x10 marks a stored record, 0x8 sends it through the
relocation walk, and 0x200 hands the word at +0x12 to the routine at 0xc9d - a
second size at +0x14, which the stored copy subtracts from +8, and one more
dword at +0x18.

All seven records now read, and they are the four sections of the program the
packer started from, which is the check that they are understood rather than
merely parsed:

| # | dest RVA | source | size | flags | what it is |
|---|---|---|---|---|---|
| 0 | 0xbc000 | 0xa454b | 0x3b3c | 0x2 | `.reloc` moved - the original's `.reloc` is 0xbc000, 0x3b3c exactly |
| 1 | 0x59000 | 0x57c7c | 0x4c8cf | 0x2 | `.rsrc` moved - the original's is at 0x59000, 0x62798 claimed |
| 2 | 0x54000 | 0x53c44 | 0x4038 | 0x2 | `.data` moved - the original's is at 0x54000, 0x40c0 claimed |
| 3 | 0x1000 | 0x1000 | 0x369c9 | 0x10 | `.text`, the stored part, moved into the image |
| 4 | 0x1000 | 0x1000 | 0x52c3e | 0x8 | `.text`'s range for the relocation walk - the original's is 0x52ca1 |
| 5 | 0xd5f2f | 0 | 0 | 0x200 | metadata for the walker at 0xc9d, word 0xb6e9 |
| 6 | 0xd5ed7 | 0 | 0 | 0x200 | metadata for the walker at 0xc9d, word 0xdee8 |

Records 0, 1, 2 and 4 carry the same dword 0xac4ecd9f at +0x14 and 0xffff0000 at
+0x18, which is a stamp the packer writes into fields those records do not use,
not data. Record 3's +0xc holds 0xa7087, one page below the size the header asks
the allocator for, and that is where its stored copy ends.

`0x5000c9d`, which the two 0x200 records feed, walks a zero-terminated list of
RVAs and writes a 16-bit word into each of them, so those records patch the image
rather than build it.

So the second stage rebuilds the image from the original's own section list, and
the `.text` it produces is the one record the records do not carry: the third
stage decodes it.

`src/pecompact_unpack.rs` reads that stage statically now (`stage2`): it finds
the stage by the prologue it locates itself with, takes the distance back to the
header from the four bytes before it, and walks the table at header+0x50 in
0x1c-byte records, refusing a count that does not end exactly at the stage's own
length field. On the sample that is header 0x900, entry 0xa18, image base
0x01000000, entry RVA 0x12d6c, 0xa8087 of allocation and seven records.

What that blob is: 2584 bytes of data, ending in a copy of the loader's own
parameter block, followed by the code the loader calls. The second stage that code
runs is not decoded, and nothing is wired to a file path.

Finding that stream needs no emulator: `pecompact_unpack::locate` reads the
entry's `mov eax, <handler>`, takes the handler's RVA, reads the 0x24-byte block
immediately before it, and gets the stream and the decompressor out of the block.
On the sample it reports handler 0xd6fec, block at file 0x4ddc8, stream at
0x4d154, decompressor 0xd6f1c, image base 0x01000000, and `decode_pe` returns the
same 5908 bytes with the same three-byte difference. The distance-14 match that appears after two literals is the first
sign - with a freshly allocated destination the stub reads zeros there and the
port does the same, so the divergence is in the token loop, not in the buffer.

So the loader does not run where the entry point says: the entry faults on
purpose, the handler writes a jump at the original entry point and returns, and
the thread continues into the loader from there. The address in `eax` is not a
plain RVA in this file, so the loader's own location is computed at run time
rather than stored, which is the part a codec still has to account for.

What is not established yet: where PECompact's stream starts and how it is
framed, the same for NsPack's and WinUpack's and kkrunchy's, and what each stub
does with the result. None of the four is claimed, and none is routed.

The acceptance test for PECompact, NsPack and WinUpack is now a byte diff
against `ORIGINAL_not-packed_calc.exe`, not containment: the original is in hand,
so a decode can be compared byte for byte and the count and location of every
difference reported. Containment stays as the check for kkrunchy, which has no
original in the set.

## ASPack: the codec decodes real objects, and no path walks them

ASPack is not in the table above because it does not decode. It is also not a name and a verdict, because every input the port needs has now been measured on three real ASPack 2.12 files (`aspack_cmd.exe`, `aspack_du.exe`, `aspack_calc.exe`, hashes recorded beside the samples).

What the stub actually carries is a 12-byte `(va, size, flags)` record table at section offset 0x5d8, ending at a zero va, with 4, 5 and 4 objects in the three files - not a fixed four, and not the `count` followed by 16-byte entries that `recover_aspack_blocks` reads. The dword at 0x5d4 is zero and terminates whatever precedes the table, which is why a read there produces a nonsense size. The sizes in the table are the unpacked sizes and are smaller than the section `VirtualSize`, which is why every decode attempt sized from the header failed with "phrase overruns output".

`aspack_lzx` decodes those ranges correctly. On `aspack_du.exe` object 0 the output begins `B9 C4 55 42 00 E8 09 3B 24 00`, real x86, and the decode is accepted only at the table's size. Resources are not compressed at all: that object's packed range is a valid `IMAGE_RESOURCE_DIRECTORY` in place, so the unpacker must copy it verbatim, and the codec's "huffman table is not a full set" error on it was the correct answer to a question that should not have been asked.

The original entry point is recoverable on all three files, by two independent routes that agree: the `mov eax,imm32; push eax; add eax,[ebp+..]` pattern at `.aspack+0x400`, and the transfer-shape search. The three values are 0x68c9, 0x829a and 0x12d6c, each inside `.text`.

What is missing is the E8/E9 fixup applied to the decoded first object, which needs the stub's mode, cmp and flag bytes. A decoder that skips it produces an image that parses, has a correct entry point and has wrong relative call targets, and no structural check can see the difference - so the fixup goes in with the decode, alongside a target-containment check: after the fixup, count `E8`/`E9` `rel32` targets that land inside an executable section, which collapses when the fixup is missing.

The four legacy layouts in `ASPACK_LAYOUTS` are not a description of these files. Their signature test identifies the stub on all three, but of the four rows only `0x41f` matches, and its OEP slot at stub+0x7a4 holds executable bytes while its blocks slot at stub+0x5d8 holds the object table. Reading the table at one fixed alignment was also wrong by a byte, because these layouts mix two origins: the signature offset is measured from the stub entry point, which sits one byte into the section, while the blocks offset is measured from the section start.

## PECompact: one real marker, one that is not there

The `PECompact2` loader signature is present in all four real PECompact files at file offset 0x218, which is the entry point plus 0x18, preceded by `33 c0 89 08`. The `2CEP` marker at the first section header plus 16 is present in none of them; that field holds `PointerToRelocations` (0x0001b200, 0x00036c00, 0x00037c00, 0x00025200). Detection should rest on the loader signature.

## Entry point and imports only: structural repair, code sections still packed

| family | what is done | function |
|---|---|---|
| FSG, Petite, PECompact, NsPack, WinUpack, MEW, kkrunchy | OEP candidate and import table located and repaired, no codec, when the file allows it | `packrec::recover` with `decoded=false`, `src/packrec.rs:334`, through `find_oep` `:192` and `repair_imports` `:219` |

That row is a route, not a result, and the difference matters. Every one of those families enters the same function, which starts by reading the code at the header's `AddressOfEntryPoint`. If that address does not land inside a section, the read fails before anything looks at a stub and the recovery errors out. On the four real ASPack and PECompact files we have, it does land inside one - 0x4c001, 0x2b001, 0xc0001 and 0x829a - so the stub is read and the recovery gets as far as the transfer shape below.

`find_oep` then looks for three shapes in the stub: `push imm32; ret`; a relative `jmp` whose target lands in a section that is executable, is not a known packed-storage section, and is not the stub's own section; and `mov eax,imm32; push eax; add eax,[ebp+..]`, the ASPack transfer shape. A stub that transfers control any other way cannot be recovered by this layer. The scan runs over the stub section's own file extent, capped at 64 KiB - the earlier fixed 8192-byte window ended before the last 0x400 to 0xc00 bytes of every ASPack stub we hold.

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

Detection covers 25 section-name signatures, 17 body markers and 3 entry-point stubs, about 32 distinct families. Three of them have a decoder that has been proven on a real file, one of those three (VMProtect) decodes only in compression mode, and MPRESS decodes one real stub family out of several it claims. Seven are routed to entry-point-and-imports recovery, which succeeds only on a file whose stub ends in one of three known transfer shapes - a route, not a result. ASPack has a working codec and no port. Everything else is a name and a verdict.

## Two gaps

1. ASPack decodes nothing on a real file, and the codec is no longer the reason. `src/aspack_lzx.rs` decodes real ASPack 2.12 objects - `tests/aspack_lzx_real.rs` decodes object 0 of `aspack_du.exe` to real x86 at the table's own size - but no path walks the object table, applies the E8/E9 fixup and writes an image. See the ASPack section above for exactly what is measured and what is still missing.

2. The structural-only families were codecs nobody had ported, and they are not equal in difficulty: FSG, MEW and Petite are small LZ-style codecs, PECompact and NsPack are larger, kkrunchy is a byte-oriented context mixer with no published format description. FSG, MEW and Petite now have a decoder in the tree (`src/fsg_unpack.rs`, `src/petite_unpack.rs`) tested on hand-built streams; what none of them has is a real file to prove the file-level path on, so none is wired into `unpack` yet and none is claimed as a decode.
