/*
 * NSDP TLV parser bounds guard for GS116Ev2/JGS516PE V2.6.0.50p5.
 *
 * Stock parser at 0xc0043610 starts at s1=0x20 with received length s4.  The
 * initial loop check at 0xc0043754 only tests s1 < s4 (sltu v0,s1,s4) before
 * reading a 4-byte TLV header (type/len) at s3+s1.  After each TLV it computes
 * v0 = s1 + declared_len + 4 (0xc004383c..0xc0043840), masks s1 to 16 bits
 * (0xc0043844 andi s1,v0,0xffff, leaving v0 as the full 32-bit sum), and jumps
 * back to 0xc004375c with a delay-slot sltu v0,s1,s4 (0xc004384c).
 *
 * p5 patches:
 *   - 0x43754: sltu v0,s1,s4 -> j 0xc01650b0 (nsdp_header_guard)
 *   - 0x43848: j 0xc004375c   -> j 0xc01650c4 (nsdp_value_guard)
 *   - 0x4384c: sltu v0,s1,s4 -> nop
 *
 * nsdp_header_guard (initial TLV and end-marker entry):
 *   Require a full 4-byte TLV header to fit: v0 = 1 iff s1+4 <= s4 (unsigned),
 *   then jump back to the stock beqz v0 branch at 0xc004375c.
 *
 * nsdp_value_guard (every subsequent TLV):
 *   At entry v0 is the unmasked 32-bit next offset and s1 is the 16-bit
 *   masked value.  Reject any 16-bit wrap (v0 >= 0x10000; sltiu immediate
 *   0x10000 is not encodable on MIPS32, so use srl/bne).  For the masked
 *   next offset, re-check that its 4-byte header fits in the frame
 *   (s1+4 <= s4), set v0=1 when it does, or reject with v0=0.  This ensures
 *   every TLV header is bounds-checked, not just the first one.
 */
    .set noreorder
    .set noat
    .text
    .globl nsdp_parser_guard
    .type nsdp_parser_guard, @function
nsdp_parser_guard:
    .globl nsdp_header_guard
    .type nsdp_header_guard, @function
nsdp_header_guard:
    addiu   $v0, $s1, 4
    sltu    $v0, $s4, $v0       /* 1 iff s1+4 > s4 */
    xori    $v0, $v0, 1         /* v0 = 1 iff s1+4 <= s4 */
    j       0xc004375c
    nop

    .globl nsdp_value_guard
    .type nsdp_value_guard, @function
nsdp_value_guard:
    srl     $t0, $v0, 16        /* nonzero iff pre-mask next offset >= 0x10000 */
    bne     $t0, $zero, reject
    nop
    addiu   $t0, $s1, 4
    sltu    $t0, $s4, $t0       /* 1 iff s1+4 > s4 */
    bne     $t0, $zero, reject
    nop
    addiu   $v0, $zero, 1       /* valid: s1+4 <= s4 implies s1 < s4 */
    j       0xc004375c
    nop
reject:
    move    $v0, $zero          /* force stock error branch */
    j       0xc004375c
    nop
    .size nsdp_parser_guard, .-nsdp_parser_guard
