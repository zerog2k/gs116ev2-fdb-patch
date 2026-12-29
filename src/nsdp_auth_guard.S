/*
 * NSDP TLV 0x001a auth-v2 guard for GS116Ev2/JGS516PE V2.6.0.50p5.
 *
 * Stock TLV 0x001a handler at 0xc0045764 zeroes an 8-byte stack buffer, copies
 * lhu(a0) bytes from the request token pointer with no length bound, and
 * compares all 8 bytes with the expected token at 0xdd00c043.  Immediately
 * after boot the expected token state is zeroed (init memsets 25 bytes at
 * 0xdd00c034); before the first TLV 0x0017 read publishes a token, a zero
 * length or eight zero bytes therefore authenticate successfully.
 *
 * This wrapper uses zero as the "no auth-v2 token published yet" sentinel:
 *   - request length must be exactly 8, else return 5 (TLV value error)
 *     without reading token bytes or touching stock auth state;
 *   - OR-reduce the eight expected token bytes at 0xdd00c043..0xdd00c04a
 *     with eight unaligned-safe lbu loads (0xdd00c043 is not word aligned);
 *     if all eight are zero return 0x0d (wrong token) without calling stock;
 *   - otherwise tail-jump to the stock handler at 0xc0045764 with $a0, $a1,
 *     $ra and $sp intact so the stock success/mismatch/lockout/failure
 *     counter behavior is preserved.
 *
 * Token publication remains exclusively via the stock TLV 0x0017 getter at
 * 0xc00454fc (memcpy of the new expected token at 0xc0045714).  The expected
 * token is never wiped by this handler; zero is reserved as the uninitialized
 * sentinel, so do not publish an all-zero token via 0x0017.
 */
    .set noreorder
    .set noat
    .text
    .globl nsdp_auth_v2_set
    .type nsdp_auth_v2_set, @function
nsdp_auth_v2_set:
    lhu     $t0, 0($a0)
    addiu   $t1, $zero, 8
    bne     $t0, $t1, bad_len
    nop
    lui     $t0, 0xdd01
    lbu     $t1, -16317($t0)    /* expected token byte 0 at 0xdd00c043 */
    lbu     $t2, -16316($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16315($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16314($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16313($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16312($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16311($t0)
    or      $t1, $t1, $t2
    lbu     $t2, -16310($t0)
    or      $t1, $t1, $t2
    beq     $t1, $zero, no_token
    nop
    j       0xc0045764
    nop
bad_len:
    addiu   $v0, $zero, 5
    jr      $ra
    nop
no_token:
    addiu   $v0, $zero, 0x0d
    jr      $ra
    nop
    .size nsdp_auth_v2_set, .-nsdp_auth_v2_set
