// cap-os capability-gate leaf — AArch64 (AAPCS64), fail-closed.
// in : x0 = packed u64  bits 0-7 held | 8-15 needed | 16 tainted | 17 is_net | 18-63 reserved (must be 0)
// out: w0 = 0 (ALLOW) | -13 (-EACCES) | -1 (-EPERM)
// Order: malformed input / missing rights -> -EACCES before taint -> -EPERM.
.text
.globl cap_gate_arm64
cap_gate_arm64:
    lsr  x1, x0, #18
    cbnz x1, .Leacces
    ubfx w1, w0, #8, #8
    cbz  w1, .Leacces
    and  w2, w0, w1
    cmp  w2, w1
    b.ne .Leacces
    lsr  w1, w0, #16
    cmp  w1, #3
    b.eq .Leperm
    mov  w0, #0
    ret
.Leperm:
    mov  w0, #-1
    ret
.Leacces:
    mov  w0, #-13
    ret
