# Memory on large files

What one analysis costs in RAM, what was measured, and what was tried and
rejected. Every number here is peak resident set on the same file:
`dotnet-sdk-win-x64.exe`, 223,456,224 bytes (213 MiB), measured from outside the
process (`ru_maxrss`, cross-checked by polling `/proc/<pid>/status` VmHWM).

## Where the peak actually is

It is not the strings stage, and it is not the endpoint scan, which is where the
first numbers pointed. `DON_MEM_TRACE=1` prints the resident set at each stage
with a wall-clock stamp; on this file every mark through the endpoint scan reads
575 MiB and the peak arrives afterwards, in the packing verdict that `net` and
`info` call at the end of their work.

Isolated by command, same file:

| command | peak |
| --- | --- |
| `packers` (parse + detection) | 443 MiB |
| `strings` (floor 5) | 477 MiB |
| `strings` (floor 4) | 658 MiB |
| `ioc` | 520 MiB |
| `hashes` | 866 MiB, now 440 MiB |
| `packed` (the verdict) | 1062 MiB, now 903 MiB |
| `net` | 1157 MiB, now 918 MiB |
| `info` | 1394 MiB, now 1005 MiB |

## What was fixed

- **Hashing** (`dbaaf02`): md5 and sha256 each copied the whole input to append
  padding, and the Authenticode hash built a second copy of the file minus the
  certificate table. All three now hash block by block over the caller's slice.
  `hashes`: 866 -> 440 MiB, which is the parse itself.
- **The packing verdict** (`5a536b0`): it extracted strings at floor 4 and then
  cloned every string of five characters or more into a second list, both alive
  beside the caller's own list. It now filters the extracted list in place after
  the behaviour scan has read it, and callers release their own list before the
  verdict runs. `packed`: 1062 -> 903, `net`: 1157 -> 918, `info`: 1125 -> 1005.
- **Strings on big files** (`2240cc8`): above 64 MiB, `info` scans the first and
  last 32 MiB and prints "strings stage capped: ...", so no output implies the
  whole file was read.

Nothing the verdict decides changed through any of it: `packed` over 79 files,
`triage` over 89 and `info` over 66 were byte-identical before and after.

## What was tried and rejected

**Sharing one floor-4 extraction between the caller and the verdict.** The idea
was that `net` and `info` would extract once at floor 4 and hand that same list to
the verdict, removing the verdict's own extraction entirely.

- Output: `net` and `info` differ on all 89 files, but only in the header line
  ("607 string(s) at a floor of 5" becomes "1415 at a floor of 4"). With that line
  excluded, 0 differences across 89 files for both commands: no IOC, endpoint,
  compiler or verdict result moved. The floor-5 list was simply a subset.
- Memory: `net` 918 -> 1115 MiB (**worse** by 197), `info` 1005 -> 852 (better by
  153), `packed` unchanged. Sharing forces the caller to carry the floor-4 list
  for the whole command - 2,765,024 strings against 1,046,216 at floor 5 on this
  file - and that costs more than the extraction it saves. `info` only improves
  because its 64 MiB cap then applies to the shared list.
- Reverted. Do not rebuild it without a reason the numbers above do not cover.

**Capping the floor-4 extraction on large files.** Rejected: it would change the
packing verdict on exactly the large files this work started from, and the verdict
is what the VMProtect detection rests on.

## The remaining cost, accepted

About 220 MiB of the peak is the floor-4 string list the verdict needs, on top of
the parse. It stays: the checks are defined at that floor, and removing the list
means capping it (changes verdicts on big files) or lowering the floor (changes
what the checks see). 1394 -> 903 MiB on the same file is where this stops.

If this is picked up again, the next honest lever is the parse itself - 440 MiB of
a 213 MiB file - not the string stages.
