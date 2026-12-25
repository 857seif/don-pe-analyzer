# Emulator model gaps

Places where the interpreter hands a packed program something different from
what Windows would, and what that changes about a result. Each entry says what
we do, what Windows does, and how to tell which one a trace is showing.

## The initial thread frame

What we do: the guest stack is mapped from 0x100000 to 0x200000. The frame the
loader leaves runs from the initial stack pointer up to the top of the stack,
0x200000, and it is built from the image and from documented loader behaviour,
one slot at a time:

- At the initial stack pointer (0x1ffefc on a 32-bit image, 0x1ffef8 on a
  64-bit one) sits the return address into the thread-start code, 0xdead0010.
  The entry point is called, not jumped to: ReactOS kernel32
  `BaseProcessStartup` calls the start routine and then `ExitThread`, and
  Windows Internals describes `RtlUserThreadStart` calling the start address
  and then `RtlExitUserThread`. The value is the emulator's stand-in for that
  return, not an address read out of the image. A return that reaches it is the
  thread finishing, not a run that failed to finish: on Windows the code that
  called the entry point takes the value it returned and ends the thread with
  it, so the stop is a clean exit and the report still says the entry point
  returned instead of exiting, which for a packer stub is the part worth
  knowing.
- A DLL's entry point is `DllMain`, and its signature is the one thing about
  the entry point that is documented rather than guessed: on a 32-bit image
  `[esp+4]` is hinstDLL (the base the image's own optional header declares),
  `[esp+8]` is DLL_PROCESS_ATTACH, which is 1, and `[esp+12]` is NULL; on a
  64-bit image the same three travel in rcx, rdx and r8.
- Everything above those slots is left zero and reported as not modelled. Those
  slots are the frames of BaseThreadInitThunk, BaseProcessStartup and their
  caller, and their contents depend on the Windows version and on how that
  build's compiler laid the frames out; neither the PE nor documented loader
  behaviour fixes them. A fabricated command line or module list would trade
  one wrong answer for another, so the frame stops where the evidence stops.
- On a 64-bit image the 32 bytes above the return address are the calling
  convention's home space for the first four arguments. The caller owns them
  and their contents are not defined for this call, so they are reported as not
  modelled too, and the argument registers rcx, rdx, r8 and r9 are left as the
  run starts them.
- Below the initial stack pointer the page is zero, which is what Windows gives
  as well for a slot the loader never filled.

The stack pointer itself follows the rule both calling conventions document: the
caller leaves the stack 16-byte aligned immediately before the call, and the
call pushes one word, so at the first instruction esp plus one word (rsp plus
one word on a 64-bit image) is 16-byte aligned.

What Windows does: the loader builds that frame before the first instruction of
the image runs, and the entry point is called with the frame in place. The
command line, the environment block, the image base and the module list are not
on the stack: they live in `RTL_USER_PROCESS_PARAMETERS`, reachable from the
PEB, which the emulator models at fs:[0x30] on a 32-bit image and gs:[0x60] on a
64-bit one with its ProcessParameters built. A stub that reads them from the
stack is reading its caller's frame, and that frame is not modelled here.

What it changes: a stub that reads the frame gets a live, mapped address in the
slot the loader fixes and zero in the rest. Before this model every slot of the
frame held zero, so a pointer computed as `[esp] + 4` became 4 and the first
read through it faulted at address 4 - which looks like a stub that computed
nonsense and is in fact the emulator handing it an empty frame. The other half
of the same story is the entry below: a slot under the initial pointer was never
the frame's to fill.

How to tell them apart in a trace: the report prints the frame one line per
slot. A line that starts `modelled [0x...] = 0x...` names a slot whose value is
derived and says from what; a line that starts `not modelled, left zero
[0x.....0x...]` names a region the model does not claim, and why. `initial_sp`
in the JSON is the pointer the run started with, and a read at or above it lands
in the frame described here. A read below it was reachable by the stub's own
pushes, so the next question is whether the run wrote that exact slot: if it
did, the value is the stub's and its provenance is a question about the stub; if
it never did, the slot still holds the zero the page was mapped with, which is
the entry below. When a run stops and a slot in the frame was never written, the
unpack notes name the slots that are modelled there, so a partial frame is never
read as a complete one.

Status: modelled for the return address and for DllMain's three arguments, and
reported slot by slot for everything else. The frame is installed once, before
the first instruction, and nothing overwrites it afterwards: the frame the
report describes is the frame the run starts from.

## A slot below the initial pointer that nothing wrote

What we do: a stack page starts zeroed, and a dword stays zero until the run
writes it. Nothing distinguishes a slot the stub wrote and then reused from a
slot it never touched, except the write log.

What Windows does: the same, for slots the loader never filled. Below the
loader's frame the page is zeroed as well, so a stub that pops past everything
it pushed reads a zero on a real system too. The difference is what happens
next: on Windows that zero is a pointer it dereferences and faults on, and the
fault is the stub's, not the model's.

What it changes: a chain that ends in a small address looks like a model gap and
is not one. Themida, step 45,311,013 of a 50,000,000 step run on a 32-bit
sample: `mov esi,[esp]` at 0x6a16f3 reads 0x1ffd20 and gets 0. The instruction
before it, `pop esi` at 0x6670b9, had loaded a valid .themida pointer
0x7e102820 into the same register and that value is discarded. ESI then goes
0 + 0x7b573ec8 (add at 0x6685a2) + 4 (ebp, add at 0x6685a8) - 0x7b573ec8 (sub at
0x668620) = 4, and `lodsd [esi]` at 0x69b2b3 faults reading address 4 at step
45,311,108. The same instruction 0x6a16f3 ran 32 times before that in a loop
from step 45,300,308 to 45,304,688, each time reading 0x1ffeb8 and getting a
nonzero pointer that rose by 4 per iteration, so the instruction is not
mismodeled and the address that matters is only the last one.

The pivot that put ESP there is the sequence at 0x668893 to 0x6670b9: `push
dword ptr [ebp+8]`, `push esp`, `mov ebx,[esp]`, `xchg [esp],esi`, `pop esp`,
`pop esi`. Two instructions in it are where a small semantics error would hide,
and both are pinned by unit tests in src/emu.rs: `pop esp` takes the loaded
value and loses the increment, and `xchg` with a memory destination swaps both
ways without moving the stack pointer. Both pass, so the stack pointer is ours
and the walk off the stack is the sample's.

How to tell them apart in a trace: for the address that fed the failing chain,
print every write to it and every read of it in step order, and read the last
write before the read rather than the last write of the run. A slot with no
write at all before the read is the zero-filled page, and the report line
"never written after load" is the evidence.

Status: not modeled, and not a defect to fix by writing the slot. Filling it
would be inventing a value the stub never asked for. Modelling the frame above
does not change this entry: the recorded read is at 0x1ffd20, under the initial
pointer, so it is a slot the frame never covered and the walk that reached it is
still the sample's.

## Anti-debug and anti-VM checks

What we do: every check in the patch set (`src/antianalysis.rs`) has two answers,
and a run uses one of them. The unpatched answer is what an analysed process
gives - the debugger is visible, the machine is a virtual one - and the patched
answer is what a clean machine gives. `emulate` uses the patched answers by
default, so a sample that detects analysis still runs; `emulate
--anti-analysis off` uses the unpatched ones, and `anti-analysis` runs both and
compares them. The values the patch set owns are written before the first
instruction: the PEB's `BeingDebugged` byte and `NtGlobalFlag` (at +0x68 in a
32-bit process, +0xBC in a 64-bit one), and the heap header's `Flags` and
`ForceFlags`. A read of one of those slots is reported as a check that fired, so
a sample that reads the PEB directly is not invisible to the report.

What Windows does: a debugged process has `BeingDebugged` set to 1 and
`NtGlobalFlag` carrying 0x70 (FLG_HEAP_ENABLE_TAIL_CHECK |
FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS); a virtual machine
answers CPUID leaf 1 with bit 31 of ecx set and leaf 0x40000000 with its vendor
string. The values here follow those definitions. The timing rates are a model,
not a measurement: a single-stepping debugger's overhead grows with the
instruction count, and the model makes the emulator's clocks grow faster when the
patches are off, so a delta check sees the shape it is looking for. The report
prints the delta the sample measured next to the rate that produced it.

What it changes: a sample that would exit on the first check keeps running, and
the report says which checks it asked and what it got, so the analyst can tell a
sample that never checks from one that checked and was satisfied.

What it does not do: the SMBIOS table behind `GetSystemFirmwareTable`, the
SetupAPI device stack, WMI, the toolhelp process list and the
`OutputDebugString` last-error trick are not modelled. Each is listed as `not
measured` in the patch table and in every report that touches it, because a
value the emulator cannot produce must read as a gap, never as a clean answer.
`docs/ANTI-ANALYSIS.md` is the full page: every check with both answers, the
artifact table, the not-measured list, and how to read a comparison.
