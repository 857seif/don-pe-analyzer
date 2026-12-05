# Emulator model gaps

Places where the interpreter hands a packed program something different from
what Windows would, and what that changes about a result. Each entry says what
we do, what Windows does, and how to tell which one a trace is showing.

## The initial thread frame

What we do: the guest stack is mapped from 0x100000 to 0x200000. The initial
stack pointer is 0x1fff00, and at that address we write one value, the exit
sentinel 0xdead0000, so a top-level return ends the run instead of running off
the stack. Every byte from 0x1fff00 up to 0x200000 stays zero.

What Windows does: the loader builds a frame at the top of the stack before the
first instruction of the image runs. At the initial stack pointer there is a
return address into the loader's thread-start code, and above it the argument
block the loader wrote: the image base, the command line, the environment
block, and the pointer fields the thread start expects.

What it changes: a stub that reads a slot in that frame gets zero where a real
system gives it a live address. A pointer computed as `[esp] + 4` then becomes
4, and the first read through it faults at address 4, which looks like a stub
that computed nonsense and is in fact the emulator handing it an empty frame.

How to tell them apart in a trace: record the initial stack pointer at start
and compare it with the address the stub read. A read at or above the initial
pointer lands in the frame described here and is ours to fix. A read below it
was reachable by the stub's own pushes, so the next question is whether the run
wrote that exact slot: if it did, the value is the stub's and its provenance is
a question about the stub; if it never did, the slot still holds the zero the
page was mapped with and the read is the frame's emptiness reaching further
down than the top of the stack, which is what the second entry records.

Status: not modeled. The obvious repair is to write a plausible frame before
the first step, but every value in it has to be a value we can defend: a
fabricated command line or a fabricated module list would trade one wrong
answer for another, so the frame has to be built from what the image itself
says, and the report has to say which parts of it are modeled and which are
zero.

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
would be inventing a value the stub never asked for.
