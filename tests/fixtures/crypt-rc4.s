.intel_syntax noprefix
.global _start
.text
_start:
    mov rbx, 0x140003000        # S table
    xor ecx, ecx
init:
    mov byte ptr [rbx+rcx], cl
    inc ecx
    cmp ecx, 256
    jne init
    mov r12, 0x140003100        # key
    mov r13d, 16                # key length
    xor ecx, ecx                # i
    xor edx, edx                # j
    xor r8d, r8d                # key index
ksa:
    movzx eax, byte ptr [rbx+rcx]
    add dl, al
    movzx r9d, byte ptr [r12+r8]
    add dl, r9b
    movzx r9d, dl
    movzx r10d, byte ptr [rbx+r9]
    mov byte ptr [rbx+rcx], r10b
    mov byte ptr [rbx+r9], al
    inc ecx
    inc r8d
    cmp r8d, r13d
    jne no_wrap
    xor r8d, r8d
no_wrap:
    cmp ecx, 256
    jne ksa
    mov r15, 0x140003200        # ciphertext
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
prga:
    inc ecx
    and ecx, 255
    movzx eax, byte ptr [rbx+rcx]
    add dl, al
    movzx r9d, dl
    movzx r10d, byte ptr [rbx+r9]
    mov byte ptr [rbx+rcx], r10b
    mov byte ptr [rbx+r9], al
    add r10b, al
    movzx r10d, r10b
    movzx r11d, byte ptr [rbx+r10]
    movzx eax, byte ptr [r15+rsi]
    xor eax, r11d
    mov byte ptr [rdi+rsi], al
    inc rsi
    cmp rsi, rbp
    jb prga
    lea rax, [rdi+0x400]
    jmp rax
