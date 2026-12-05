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
lies in the region the stub's own pushes reached, so whatever is there was
written during the run and the provenance of the value is a question about the
stub, not about the frame.

Status: not modeled. The obvious repair is to write a plausible frame before
the first step, but every value in it has to be a value we can defend: a
fabricated command line or a fabricated module list would trade one wrong
answer for another, so the frame has to be built from what the image itself
says, and the report has to say which parts of it are modeled and which are
zero.
