# Anti-debug and anti-VM patches

A sample that finds a debugger or a virtual machine usually stops doing anything
worth watching: it exits, it sleeps, or it decrypts a different payload. Don's
emulator is both of those things at once - it is a debugger and it is not the
machine the sample expects - so without a patch set the run ends before the
analyst sees the part that matters.

The patch set answers each check twice. The **unpatched** answer is what an
analysed process gives: the debugger is visible, the machine is a virtual one.
The **patched** answer is what a clean machine gives. A run uses one of the two,
and the report says which, and records every check that fired with what the
sample asked and what it got back.

## Running it

    don sample.exe anti-analysis                # run twice and compare
    don sample.exe anti-analysis --list         # the patch table, nothing run
    don sample.exe emulate --anti-analysis off  # one run, analysed-process answers
    don sample.exe emulate                      # one run, clean-machine answers (default)

`emulate` answers as a clean machine by default, because that is the run that
gets past the check. `anti-analysis` runs the same file twice - once with the
patches off, once with them on - and prints the comparison: which checks fired,
what each run returned, and where the two runs diverge.

Nothing is executed natively in either run. Both use the same interpreter and
the same fake Windows API layer described in `docs/EMULATOR-MODEL-GAPS.md`; the
only difference is the value each stub returns.

## What the report shows

Text (`emulate`):

    anti-analysis: 4 check(s) fired, answered as a clean machine (patches on)
      [12] debug.is_debugger_present: IsDebuggerPresent() -> 0 [modelled]
      [40] debug.peb_being_debugged: read at 0x7ffdf002 -> 0 [modelled]
      [88] timing.rdtsc: rdtsc read -> rdtsc returned 0x58: delta 0x1 over 1 instruction(s) [modelled]
      [120] vm.smbios_table: GetSystemFirmwareTable(RSMB (raw SMBIOS)) -> 0, the table is not modelled [not measured]

JSON (`--json`): the report carries `anti_analysis` (one object per check: `id`,
`step`, `check`, `unpatched`, `patched`, `returned`, `modelled`, `note`) and
`anti_analysis_patched` (which set of answers this run used). The comparison
document carries `unpatched`, `patched`, `comparison` and the patch table
itself.

## The checks

### Debugger

| id | what the sample asks | unpatched | patched |
| --- | --- | --- | --- |
| `debug.is_debugger_present` | `IsDebuggerPresent()` | 1 | 0 |
| `debug.check_remote_debugger` | `CheckRemoteDebuggerPresent(GetCurrentProcess(), &b)` | `*b = 1` | `*b = 0` |
| `debug.nt_query_debug_port` | `NtQueryInformationProcess(ProcessDebugPort)` | `-1` | 0 |
| `debug.nt_query_debug_object` | `NtQueryInformationProcess(ProcessDebugObjectHandle)` | `0x4` | 0 |
| `debug.nt_query_debug_flags` | `NtQueryInformationProcess(ProcessDebugFlags)` | 0 | 1 |
| `debug.peb_being_debugged` | `PEB->BeingDebugged` read directly | 1 | 0 |
| `debug.peb_nt_global_flag` | `PEB->NtGlobalFlag` read directly | `0x70` | 0 |
| `debug.heap_flags` | heap header `Flags` / `ForceFlags` | `0x50000062` / `0x40000060` | 2 / 0 |
| `debug.thread_hide_from_debugger` | `NtSetInformationThread(ThreadHideFromDebugger)` | recorded | recorded |

`ProcessDebugFlags` is inverted: 1 means "no debugger". A sample that treats it
as a boolean gets it backwards, and the report prints the value rather than a
verdict, so the mistake is visible in the trace.

`NtGlobalFlag` lives at `PEB+0x68` in a 32-bit process and `PEB+0xBC` in a
64-bit one; the emulator writes the offset that matches the image's width.

The PEB and the heap header are written before the first instruction, so a
sample that reads them with no API call in between sees the same answer as one
that calls `IsDebuggerPresent`. A read of one of those slots is reported as a
check that fired, which is how a direct PEB read shows up in the trace.

### Timing

| id | check | unpatched rate | patched rate |
| --- | --- | --- | --- |
| `timing.rdtsc` | `rdtsc` delta | 0x10000 ticks per instruction | 1 tick per instruction |
| `timing.qpc` | `QueryPerformanceCounter` delta | 0x3e8000 ticks per instruction | 0x3e8 (the stub's 10 MHz clock) |
| `timing.tick_count` | `GetTickCount(64)` delta | 0x400 ms per instruction | 1 ms per instruction |

The delta the sample measures is printed as measured - `delta 0x58 over 88
instruction(s)`. The rate is a model: a single-stepping debugger's overhead
grows with the instruction count, and the model makes it grow faster than a
clean run. It is not a measurement of any particular debugger, and the report
says so rather than claiming the sample's own threshold was crossed.

### Virtual machine

| id | what the sample asks | unpatched | patched |
| --- | --- | --- | --- |
| `vm.cpuid_hypervisor_bit` | cpuid leaf 1, ecx bit 31 | set | clear |
| `vm.cpuid_hypervisor_vendor` | cpuid leaf 0x40000000 | max leaf 0x40000010, "VMwareVMware" | leaf not supported |
| `vm.service_name` | a guest service or driver name | opens | `ERROR_SERVICE_DOES_NOT_EXIST` |
| `vm.driver_file` | a guest driver or tool path | exists | `ERROR_FILE_NOT_FOUND` |
| `vm.registry_key` | a key only a VM has | opens | `ERROR_FILE_NOT_FOUND` |
| `vm.registry_value` | a value under that key | the vendor string | `ERROR_FILE_NOT_FOUND` |
| `vm.mac_prefix` | the adapter's first three bytes | `08:00:27` (VirtualBox) | `3c:97:0e` (a real OUI) |
| `vm.disk_string` | the volume label | "VBOX HARDDISK" | "Samsung SSD 870" |
| `vm.bios_vendor` | the BIOS vendor key | "innotek GmbH" | "ASUSTeK COMPUTER INC." |

The artifact table (`src/antianalysis.rs`, `ARTIFACTS`) is what the name-based
checks match against: guest additions, drivers and services for VirtualBox,
VMware, Hyper-V, QEMU, Parallels, Sandboxie, Bochs and Xen, plus the disk and
firmware strings those products leave behind. A name is matched
case-insensitively anywhere in the path or key, because a path puts it behind a
directory and a key puts it behind its hive.

Leaf 0x40000000 returns the vendor in the order the leaf documents (ebx, ecx,
edx), and leaf 0x40000001 answers with the VMware backdoor magic `0x564d5868`,
so a sample that reads either leaf sees a machine that is consistent with
itself.

The adapter record `GetAdaptersInfo` returns is one `IP_ADAPTER_INFO` in the
process width, with `AddressLength` and `Address` at the offsets the SDK header
gives them (+400/+404 on 32-bit, +404/+408 on 64-bit). The report prints those
offsets next to the MAC so a reader can check them against the header.

## What is not measured

These are listed as `not measured` in the table and in every report that
touches them. A check that reads not measured is a gap in the emulator, never
evidence that the sample found nothing.

- `vm.smbios_table` - the raw SMBIOS table behind
  `GetSystemFirmwareTable('RSMB')` is not built. The stub returns 0, which a
  sample reads as an unsupported query.
- `vm.device_stack` - SetupAPI and the storage ioctls are not stubbed, so a
  device enumeration returns failure. The disk label through
  `GetVolumeInformation` is the modelled half of this check.
- `vm.wmi` - COM is not emulated, so `CoCreateInstance` fails and the query
  never happens. The registry values those classes read are modelled instead.
- `vm.process_list` - a toolhelp snapshot is empty, which reads as a machine
  with no processes rather than as a clean one.
- `debug.output_debug_string` - the last error a real debugger leaves after
  `OutputDebugString` depends on the Windows build and on whether the debugger
  handled the exception. The stub leaves the last error unchanged and the
  report does not claim a detection either way.

## Reading a comparison

`don sample.exe anti-analysis` prints the two runs' step counts and stop
reasons first, then one row per check that fired in either run:

    patch                     check                               verdict
    debug.is_debugger_present IsDebuggerPresent()                 patched: the answer changed
    timing.rdtsc              rdtsc read                          patched: the answer changed
    vm.smbios_table           GetSystemFirmwareTable(RSMB ...)    not measured

Two things worth reading out of it:

- **A check that fires only without the patches** is the check the sample used
  to decide it was being analysed. If the patched run then continues past the
  point the unpatched run stopped at, the patch set did its job on this sample.
- **A check that fires in both runs with the same answer** is either not
  switched by the patch set or is being asked in a way the emulator does not
  distinguish. The row says which patch it is, so the next step is the patch
  table, not a guess.

The comparison is a measurement of this emulator, not of the sample's behaviour
on a real machine: a real debugger has values Don does not model (a real
`NtQueryInformationProcess` handle, a real TSC rate, a real adapter list), and
the row that says `not measured` is the honest boundary.
