/*
 * NSDP TLV 0x0015 FDB get handler for GS116Ev2/JGS516PE V2.6.0.50p5 (auth-v2). JGS516PE is expected to be firmware-identical but untested.
 *
 * Entry ABI (called by __tlv_get_one at 0xc0042ecc):
 *   $a0 = pointer to u16 out_len (initialised to request value length)
 *   $a1 = pointer to request TLV value (must be exactly 10 bytes:
 *         u16 BE start cursor at request[0:2] +
 *         8-byte NSDP auth-v2 token at request[2:10])
 *   $a2 = pointer to 0x40-byte zeroed output buffer
 * Return:
 *   $v0 = 0 on success (out_len and output buffer filled), 2 on invalid length,
 *         or the nonzero return code from the TLV 0x001a auth handler
 *         (0x0d wrong token, 0x0e lockout) directly on auth failure.
 *
 * Authentication:
 *   Requires request length == 10.  Before using start (including start ==
 *   0xffff), builds a local u16 auth_len = 8 and calls the p5 TLV 0x001a
 *   auth-v2 guard at 0xc0165030 (which validates length==8 and a published
 *   non-zero expected token, then tail-jumps to the stock firmware auth
 *   handler at 0xc0045764) with:
 *     $a0 = &auth_len (u16, 8)
 *     $a1 = request value + 2 (8-byte token)
 *   Nonzero return (5 bad length, 0x0d wrong token / uninitialized sentinel,
 *   0x0e lockout) is returned directly without calling fdb_mac_getnext or
 *   modifying the output buffer.
 *
 * Output format:
 *   u16 BE next_start, u16 BE returned_count,
 *   returned_count records of 10 bytes:
 *     u8 iftype, u8 ifid, u16 BE vid, u8 mac[6]
 *
 * Enumeration (v3):
 *   Sweep 1 uses flag=1:
 *     - physical ports ids 0..16: filter.iftype=1, filter.ifid=id, mask=1
 *     - trunks ids 0..8:          filter.iftype=2, filter.ifid=id, mask=2
 *   For each interface, the 0x40-byte state buffer is zeroed and
 *   fdb_mac_getnext (0xc0038c44) is called until nonzero return.
 *   If the complete flag=1 sweep yields ZERO successful entries, the same full
 *   sweep (ports 0..16 / trunks 0..8) is repeated with flag=0.  Any flag=1 entry
 *   (including entries skipped by the start cursor) commits to flag=1 so the
 *   fallback choice is deterministic across pages.
 *   Within a sweep, up to 6 records are copied; a 7th matching entry proves
 *   there is another page.  Interface filters are disjoint per interface id;
 *   id 0 is tried like any other id (subset risk documented in report).
 *
 * MIPS32 big-endian, o32 ABI, no $gp/$pic/GOT assumptions.
 * Callee-saved registers $s0-$s7 and $ra are preserved.
 */
    .set noreorder
    .set noat
    .text
    .globl fdb_tlv_get
    .type fdb_tlv_get, @function
fdb_tlv_get:
    addiu   $sp, $sp, -0x90
    sw      $ra, 0x78($sp)
    sw      $s7, 0x74($sp)
    sw      $s6, 0x70($sp)
    sw      $s5, 0x6c($sp)
    sw      $s4, 0x68($sp)
    sw      $s3, 0x64($sp)
    sw      $s2, 0x60($sp)
    sw      $s1, 0x5c($sp)
    sw      $s0, 0x58($sp)

    move    $s0, $a0            /* out_len pointer */
    move    $s1, $a1            /* request value pointer */
    move    $s2, $a2            /* output buffer pointer */

    /* Require exactly 10 request bytes: u16 BE start + 8-byte auth-v2 token. */
    lhu     $t0, 0($s0)
    addiu   $t1, $zero, 10
    bne     $t0, $t1, invalid
    nop

    /* Validate NSDP auth-v2 token via the p5 guard at 0xc0165030 (which
     * tail-jumps to stock handler 0xc0045764): a0=&u16 auth_len=8,
     * a1=request token (request value + 2).  Nonzero return (0x0d wrong
     * token / uninitialized sentinel / 0x0e lockout) is returned directly;
     * v0 is preserved through the epilogue. */
    addiu   $t0, $zero, 8
    sh      $t0, 0x88($sp)
    addiu   $a0, $sp, 0x88
    addiu   $a1, $s1, 2
    jal     0xc0165030
    nop
    bne     $v0, $zero, epilogue
    nop

    /* start = big-endian u16 at request value (parsed after successful auth) */
    lbu     $t0, 0($s1)
    lbu     $t1, 1($s1)
    sll     $t0, $t0, 8
    or      $s1, $t0, $t1

    /* Local state at sp+0x00 (0x40 bytes), raw/filter at sp+0x40 (0x18 bytes).
     * Other locals: sp+0x80 = found_any, sp+0x84 = sweep_flag (1 or 0),
     * sp+0x88 = u16 auth_len (8). */
    move    $s6, $sp
    addiu   $s7, $sp, 0x40

    /* Zero initial state buffer (16 words). */
    move    $t0, $s6
    addiu   $t1, $zero, 16
zero_state_first:
    sw      $zero, 0($t0)
    addiu   $t0, $t0, 4
    addiu   $t1, $t1, -1
    bne     $t1, $zero, zero_state_first
    nop

    /* Zero raw/filter buffer (6 words). */
    move    $t0, $s7
    addiu   $t1, $zero, 6
zero_record:
    sw      $zero, 0($t0)
    addiu   $t0, $t0, 4
    addiu   $t1, $t1, -1
    bne     $t1, $zero, zero_record
    nop

    /* start == 0xffff: return empty terminal page without enumerating. */
    ori     $t0, $zero, 0xffff
    beq     $s1, $t0, empty_page
    nop

    /* Initial sweep uses flag=1; fallback to flag=0 only if it finds nothing. */
    addiu   $t0, $zero, 1
    sw      $t0, 0x84($sp)
start_sweep:
    sw      $zero, 0x80($sp)    /* found_any = 0 */
    move    $s3, $zero          /* interface index 0..25 */
    move    $s4, $zero          /* collected count */
    move    $s5, $s1            /* logical entries left to skip */

    /* Zero state at the start of each interface. */
init_interface:
    move    $t0, $s6
    addiu   $t1, $zero, 16
zero_state:
    sw      $zero, 0($t0)
    addiu   $t0, $t0, 4
    addiu   $t1, $t1, -1
    bne     $t1, $zero, zero_state
    nop

interface_loop:
    /* interface index 0..16 => port id=index (0..16), iftype/mask=1;
     * interface index 17..25 => trunk id=index-17 (0..8), iftype/mask=2. */
    sltiu   $t0, $s3, 0x11
    beq     $t0, $zero, trunk_params
    nop
    addiu   $t1, $zero, 1
    move    $t2, $s3
    j       set_filter
    nop
trunk_params:
    addiu   $t1, $zero, 2
    addiu   $t2, $s3, -0x11
set_filter:
    /* Re-seed the filter/out struct before every getnext call. */
    sw      $t1, 0($s7)
    sw      $t2, 4($s7)
    move    $a0, $s6            /* state */
    move    $a1, $t1            /* filter_mask = 1 (port) or 2 (trunk) */
    move    $a2, $s7            /* raw entry / filter struct */
    lw      $a3, 0x84($sp)      /* flag = 1 normally, 0 in fallback sweep */
    jal     0xc0038c44          /* fdb_mac_getnext */
    nop

    bne     $v0, $zero, next_interface
    nop

    /* A successful getnext (even if later skipped by start) commits to this
     * sweep's flag value. */
    addiu   $t0, $zero, 1
    sw      $t0, 0x80($sp)

    bne     $s5, $zero, skip_one
    nop

    addiu   $t0, $zero, 6
    beq     $s4, $t0, more_pages
    nop

    /* Copy compact 10-byte record to out+4+10*count. */
    sll     $t0, $s4, 3
    sll     $t1, $s4, 1
    addu    $t0, $t0, $t1
    addu    $t2, $s2, $t0
    addiu   $t2, $t2, 4

    lbu     $t1, 3($s7)         /* iftype: low byte of big-endian u32 at +0 */
    sb      $t1, 0($t2)
    lbu     $t1, 7($s7)         /* ifid: low byte of big-endian u32 at +4 */
    sb      $t1, 1($t2)
    lbu     $t1, 10($s7)        /* vid high byte (u32 BE at +8) */
    sb      $t1, 2($t2)
    lbu     $t1, 11($s7)        /* vid low byte */
    sb      $t1, 3($t2)
    lbu     $t1, 12($s7)        /* mac[0] */
    sb      $t1, 4($t2)
    lbu     $t1, 13($s7)        /* mac[1] */
    sb      $t1, 5($t2)
    lbu     $t1, 14($s7)        /* mac[2] */
    sb      $t1, 6($t2)
    lbu     $t1, 15($s7)        /* mac[3] */
    sb      $t1, 7($t2)
    lbu     $t1, 16($s7)        /* mac[4] */
    sb      $t1, 8($t2)
    lbu     $t1, 17($s7)        /* mac[5] */
    sb      $t1, 9($t2)

    addiu   $s4, $s4, 1
    j       interface_loop
    nop

skip_one:
    addiu   $s5, $s5, -1
    j       interface_loop
    nop

next_interface:
    addiu   $s3, $s3, 1
    sltiu   $t0, $s3, 0x1a      /* 26 interfaces: 17 ports + 9 trunks */
    bne     $t0, $zero, init_interface
    nop

    /* Complete sweep finished: if it produced at least one entry, use it. */
    lw      $t0, 0x80($sp)
    bne     $t0, $zero, no_more
    nop

    /* Sweep produced zero entries: fallback flag=1 -> flag=0 once. */
    lw      $t0, 0x84($sp)
    beq     $t0, $zero, no_more
    nop
    sw      $zero, 0x84($sp)
    j       start_sweep
    nop

more_pages:
    /* next_start = start + 6; 0xffff is the terminal sentinel */
    addiu   $t0, $s1, 6
    sltiu   $t1, $t0, 0xffff
    beq     $t1, $zero, more_cap
    nop
    srl     $t2, $t0, 8
    sb      $t2, 0($s2)
    sb      $t0, 1($s2)
    j       more_count
    nop
more_cap:
    ori     $t0, $zero, 0xffff
    srl     $t2, $t0, 8
    sb      $t2, 0($s2)
    sb      $t0, 1($s2)
more_count:
    addiu   $t0, $zero, 6
    sb      $zero, 2($s2)
    sb      $t0, 3($s2)
    addiu   $t0, $zero, 64
    sh      $t0, 0($s0)
    move    $v0, $zero
    j       epilogue
    nop

no_more:
    /* next_start = 0xffff, count = collected, length = 4 + 10*count */
    ori     $t0, $zero, 0xffff
    srl     $t1, $t0, 8
    sb      $t1, 0($s2)
    sb      $t0, 1($s2)
    srl     $t1, $s4, 8
    sb      $t1, 2($s2)
    sb      $s4, 3($s2)
    sll     $t0, $s4, 3
    sll     $t1, $s4, 1
    addu    $t0, $t0, $t1
    addiu   $t0, $t0, 4
    sh      $t0, 0($s0)
    move    $v0, $zero
    j       epilogue
    nop

empty_page:
    ori     $t0, $zero, 0xffff
    srl     $t1, $t0, 8
    sb      $t1, 0($s2)
    sb      $t0, 1($s2)
    sb      $zero, 2($s2)
    sb      $zero, 3($s2)
    addiu   $t0, $zero, 4
    sh      $t0, 0($s0)
    move    $v0, $zero
    j       epilogue
    nop

invalid:
    addiu   $v0, $zero, 2

epilogue:
    lw      $ra, 0x78($sp)
    lw      $s7, 0x74($sp)
    lw      $s6, 0x70($sp)
    lw      $s5, 0x6c($sp)
    lw      $s4, 0x68($sp)
    lw      $s3, 0x64($sp)
    lw      $s2, 0x60($sp)
    lw      $s1, 0x5c($sp)
    lw      $s0, 0x58($sp)
    jr      $ra
    addiu   $sp, $sp, 0x90
    .size fdb_tlv_get, .-fdb_tlv_get
