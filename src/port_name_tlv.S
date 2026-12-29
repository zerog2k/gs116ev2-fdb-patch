/*
 * NSDP TLV 0xB000 port-name get handler for GS116Ev2/JGS516PE
 * V2.6.0.50p4. JGS516PE is expected to be firmware-identical but untested.
 *
 * Entry ABI (called by __tlv_get_one at 0xc0042ecc):
 *   $a0 = pointer to u16 out_len (initialised to 1 by bulk dispatch)
 *   $a1 = pointer to request TLV value (must be exactly one byte: port)
 *   $a2 = pointer to 0x40-byte zeroed output buffer
 * Return:
 *   $v0 = 0 on success (out_len and output buffer filled),
 *         4 on invalid request length (TLV length error),
 *         5 on invalid port (TLV value error),
 *         2 when the config read fails (out_len/output left untouched).
 *
 * Output format (GS110EMX-compatible PORT_NAME TLV):
 *   u8 port, followed by the port description bytes from the stock web UI
 *   "Port Description" field (no NUL terminator).  Empty description yields a
 *   1-byte value containing only the port number.
 *
 * Data source:
 *   Config item 1039 (0x040f), 1536 bytes = 24 x 64-byte NUL-terminated
 *   records.  Port p is at (p-1) * 64.  Read via the stock config read API at
 *   0xc004c8dc (id, buffer, max_len).  On GS116Ev2/JGS516PE only ports 1..16
 *   exist, so a 1024-byte stack buffer suffices.
 *
 * Stack frame (0x430 bytes, 8-byte aligned):
 *   sp+0x000..0x00f  o32 outgoing argument area
 *   sp+0x010..0x40f  1024-byte config buffer
 *   sp+0x410..0x420  saved $s0-$s3 and $ra
 *
 * MIPS32 big-endian, o32 ABI, no $gp/$pic/GOT assumptions.
 * Callee-saved registers $s0-$s3 and $ra are preserved.
 */
    .set noreorder
    .set noat
    .text
    .globl port_name_tlv_get
    .type port_name_tlv_get, @function
port_name_tlv_get:
    addiu   $sp, $sp, -0x430
    sw      $ra, 0x420($sp)
    sw      $s3, 0x41c($sp)
    sw      $s2, 0x418($sp)
    sw      $s1, 0x414($sp)
    sw      $s0, 0x410($sp)

    move    $s0, $a0            /* out_len pointer */
    move    $s1, $a1            /* request value pointer */
    move    $s2, $a2            /* output buffer pointer */

    /* Require exactly one request byte: port number. */
    lhu     $t0, 0($s0)
    addiu   $t1, $zero, 1
    bne     $t0, $t1, bad_len
    nop

    /* port = request[0]; must be 1..port_count and at most 16. */
    lbu     $s3, 0($s1)
    beq     $s3, $zero, bad_port
    nop
    jal     0xc0031a64          /* port count */
    nop
    sltu    $t0, $v0, $s3       /* port_count < port */
    bne     $t0, $zero, bad_port
    nop
    sltiu   $t0, $s3, 0x11      /* port <= 16 */
    beq     $t0, $zero, bad_port
    nop

    /* record = sp+0x10 + (port - 1) * 64.  Zero the 64-byte record first. */
    addiu   $t0, $s3, -1
    sll     $t0, $t0, 6
    addiu   $a1, $sp, 0x10      /* config buffer */
    addu    $s1, $a1, $t0
    move    $t1, $s1
    addiu   $t2, $zero, 16
zero_record:
    sw      $zero, 0($t1)
    addiu   $t1, $t1, 4
    addiu   $t2, $t2, -1
    bne     $t2, $zero, zero_record
    nop

    /* Read config item 1039 (0x040f): port * 64 bytes from the start. */
    addiu   $a0, $zero, 1039
    sll     $a2, $s3, 6
    jal     0xc004c8dc
    nop
    bne     $v0, $zero, config_fail
    nop

    /* Emit port byte followed by up to 63 description bytes (stop at NUL). */
    sb      $s3, 0($s2)
    move    $t0, $zero          /* copied count */
    addiu   $t1, $s2, 1
    move    $t2, $s1
    addiu   $t3, $zero, 63
copy_loop:
    beq     $t0, $t3, copy_done
    nop
    lbu     $t4, 0($t2)
    beq     $t4, $zero, copy_done
    nop
    sb      $t4, 0($t1)
    addiu   $t0, $t0, 1
    addiu   $t1, $t1, 1
    addiu   $t2, $t2, 1
    b       copy_loop
    nop
copy_done:
    addiu   $t0, $t0, 1
    sh      $t0, 0($s0)
    move    $v0, $zero
    b       epilogue
    nop
bad_len:
    addiu   $v0, $zero, 4
    b       epilogue
    nop
bad_port:
    addiu   $v0, $zero, 5
    b       epilogue
    nop
config_fail:
    addiu   $v0, $zero, 2
epilogue:
    lw      $ra, 0x420($sp)
    lw      $s3, 0x41c($sp)
    lw      $s2, 0x418($sp)
    lw      $s1, 0x414($sp)
    lw      $s0, 0x410($sp)
    jr      $ra
    addiu   $sp, $sp, 0x430
    .size port_name_tlv_get, .-port_name_tlv_get
