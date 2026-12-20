# cap-os capability-gate leaf — x86-64 SysV, hand-written, fail-closed.
# in : rdi = packed u64  bits 0-7 held | 8-15 needed | 16 tainted | 17 is_net | 18-63 reserved (must be 0)
# out: eax = 0 (ALLOW) | -13 (-EACCES) | -1 (-EPERM)
# Order: malformed input / missing rights -> -EACCES before taint -> -EPERM.
.intel_syntax noprefix
.text
.globl cap_gate
cap_gate:
    mov rax, rdi
    shr rax, 18          # any reserved bit set -> deny
    jnz .Leacces
    mov eax, edi
    shr eax, 8
    movzx ecx, al        # ecx = needed
    test ecx, ecx        # needed == 0 is malformed -> deny
    jz .Leacces
    mov edx, edi
    and edx, ecx         # (held & needed); bits >7 of edi are masked by ecx <= 0xff
    cmp edx, ecx
    jne .Leacces
    mov eax, edi
    shr eax, 16          # eax = tainted | is_net << 1  (0..3, reserved bits already 0)
    cmp eax, 3
    je .Leperm
    xor eax, eax
    ret
.Leperm:
    mov eax, -1
    ret
.Leacces:
    mov eax, -13
    ret
