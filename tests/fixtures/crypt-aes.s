# AES-128-CTR keystream generator written by hand for Don's x86-64 interpreter.
# Memory layout (absolute addresses are patched per build, see mk_aes.py):
#   0x...6000 STATE (16)   0x...6100 ROUNDKEYS (176)   0x...6200 SBOX (256)
#   0x...6400 COUNTER (16) 0x...6500 CIPHERTEXT         0x...6800 SCRATCH (32)
# Registers: rbx=state r12=roundkeys r13=sbox r14=counter r15=ciphertext
#            rdi=output rbp=length rsi=payload offset r8d=round
.intel_syntax noprefix
.global _start

# xtime: multiply the byte in \r by x in GF(2^8), using \t as scratch
.macro XT r, t
    mov \t, \r
    shl \t, 1
    and \t, 0xff
    test \r, 0x80
    jz 1f
    xor \t, 0x1b
1:
    mov \r, \t
.endm

# one MixColumns output byte: dst[off] = a[src] ^ t ^ xtime(a[src]^a[pair])
.macro COLBYTE off, src, pair
    movzx eax, byte ptr [rbx+\src]
    movzx edx, byte ptr [rbx+\pair]
    xor edx, eax
    XT edx, r11d
    xor edx, eax
    movzx eax, byte ptr [rbx+16]
    xor edx, eax
    mov byte ptr [rbx+16+\off], dl
.endm

.text
_start:
    mov rbx, 0x140006000
    mov r12, 0x140006100
    mov r13, 0x140006200
    mov r14, 0x140006400
    mov r15, 0x140006510
    xor esi, esi
block:
    xor ecx, ecx
init:
    mov al, byte ptr [r14+rcx]
    xor al, byte ptr [r12+rcx]
    mov byte ptr [rbx+rcx], al
    inc ecx
    cmp ecx, 16
    jne init
    mov r8d, 1
round:
    # SubBytes
    xor ecx, ecx
sb:
    movzx eax, byte ptr [rbx+rcx]
    movzx eax, byte ptr [r13+rax]
    mov byte ptr [rbx+rcx], al
    inc ecx
    cmp ecx, 16
    jne sb
    # ShiftRows, through a copy of the state (bytes 16..31 of the scratch area)
    mov al, byte ptr [rbx+0]
    mov byte ptr [rbx+16], al
    mov al, byte ptr [rbx+5]
    mov byte ptr [rbx+17], al
    mov al, byte ptr [rbx+10]
    mov byte ptr [rbx+18], al
    mov al, byte ptr [rbx+15]
    mov byte ptr [rbx+19], al
    mov al, byte ptr [rbx+4]
    mov byte ptr [rbx+20], al
    mov al, byte ptr [rbx+9]
    mov byte ptr [rbx+21], al
    mov al, byte ptr [rbx+14]
    mov byte ptr [rbx+22], al
    mov al, byte ptr [rbx+3]
    mov byte ptr [rbx+23], al
    mov al, byte ptr [rbx+8]
    mov byte ptr [rbx+24], al
    mov al, byte ptr [rbx+13]
    mov byte ptr [rbx+25], al
    mov al, byte ptr [rbx+2]
    mov byte ptr [rbx+26], al
    mov al, byte ptr [rbx+7]
    mov byte ptr [rbx+27], al
    mov al, byte ptr [rbx+12]
    mov byte ptr [rbx+28], al
    mov al, byte ptr [rbx+1]
    mov byte ptr [rbx+29], al
    mov al, byte ptr [rbx+6]
    mov byte ptr [rbx+30], al
    mov al, byte ptr [rbx+11]
    mov byte ptr [rbx+31], al
    xor ecx, ecx
copyback:
    mov al, byte ptr [rbx+16+rcx]
    mov byte ptr [rbx+rcx], al
    inc ecx
    cmp ecx, 16
    jne copyback
    cmp r8d, 10
    je addkey
    # MixColumns: t = a0^a1^a2^a3 goes into state[16], results into state[17..32]
    xor ecx, ecx
mixcol:
    mov eax, ecx
    shl eax, 2
    mov r9d, eax
    movzx eax, byte ptr [rbx+r9]
    movzx edx, byte ptr [rbx+r9+1]
    xor eax, edx
    movzx edx, byte ptr [rbx+r9+2]
    xor eax, edx
    movzx edx, byte ptr [rbx+r9+3]
    xor eax, edx
    mov byte ptr [rbx+16], al
    # four output bytes for this column, straight from the pre-mix column bytes
    movzx eax, byte ptr [rbx+r9]
    movzx edx, byte ptr [rbx+r9+1]
    xor edx, eax
    XT edx, r11d
    xor edx, eax
    movzx eax, byte ptr [rbx+16]
    xor edx, eax
    mov byte ptr [rbx+17], dl
    movzx eax, byte ptr [rbx+r9+1]
    movzx edx, byte ptr [rbx+r9+2]
    xor edx, eax
    XT edx, r11d
    xor edx, eax
    movzx eax, byte ptr [rbx+16]
    xor edx, eax
    mov byte ptr [rbx+18], dl
    movzx eax, byte ptr [rbx+r9+2]
    movzx edx, byte ptr [rbx+r9+3]
    xor edx, eax
    XT edx, r11d
    xor edx, eax
    movzx eax, byte ptr [rbx+16]
    xor edx, eax
    mov byte ptr [rbx+19], dl
    movzx eax, byte ptr [rbx+r9+3]
    movzx edx, byte ptr [rbx+r9]
    xor edx, eax
    XT edx, r11d
    xor edx, eax
    movzx eax, byte ptr [rbx+16]
    xor edx, eax
    mov byte ptr [rbx+20], dl
    # write the four results back over the column
    mov al, byte ptr [rbx+17]
    mov byte ptr [rbx+r9], al
    mov al, byte ptr [rbx+18]
    mov byte ptr [rbx+r9+1], al
    mov al, byte ptr [rbx+19]
    mov byte ptr [rbx+r9+2], al
    mov al, byte ptr [rbx+20]
    mov byte ptr [rbx+r9+3], al
    inc ecx
    cmp ecx, 4
    jne mixcol
addkey:
    mov eax, r8d
    shl eax, 4
    xor ecx, ecx
ark:
    mov dl, byte ptr [r12+rax]
    xor byte ptr [rbx+rcx], dl
    inc eax
    inc ecx
    cmp ecx, 16
    jne ark
    inc r8d
    cmp r8d, 11
    jne round
    # keystream is in the state now
    xor ecx, ecx
outb:
    mov al, byte ptr [r15+rsi]
    xor al, byte ptr [rbx+rcx]
    mov byte ptr [rdi+rsi], al
    inc rsi
    inc ecx
    cmp ecx, 16
    jne outb
    # big-endian counter increment
    mov ecx, 15
ctr:
    inc byte ptr [r14+rcx]
    jne ctrdone
    dec ecx
    jns ctr
ctrdone:
    cmp rsi, rbp
    jb block
    lea rax, [rdi+0x400]
    jmp rax
