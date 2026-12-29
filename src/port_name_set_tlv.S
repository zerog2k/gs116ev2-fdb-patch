/*
 * NSDP TLV 0xB000 port-name set handler for GS116Ev2/JGS516PE
 * V2.6.0.50p4. JGS516PE is expected to be firmware-identical but untested.
 *
 * Entry ABI (called by stock NSDP set dispatch after auth-v2 validation):
 *   $a0 = pointer to u16 request_len (request TLV value length)
 *   $a1 = pointer to request TLV value (u8 port + description bytes)
 *   $a2 = pointer to 64-byte zeroed scratch buffer (unused)
 * Return:
 *   $v0 = 0 on success (out_len/output are never touched),
 *         4 on invalid request length (must be 1..64 bytes),
 *         5 on invalid port (must be 1..port_count and <=16) or non-printable
 *           description byte,
 *         2 when config read or config write fails.
 *
 * Request value:
 *   u8 port, followed by 0..63 printable ASCII (0x20..0x7e) description bytes.
 *   Length 1 clears the description; length 2..64 sets 1..63 name bytes.
 *
 * Data source / storage:
 *   Config item 1039 (0x040f), 1536 bytes = 24 x 64-byte NUL-terminated
 *   records.  Port p is at (p-1) * 64.  Read via stock 0xc004c8dc(id, buf,
 *   len) and write back via stock 0xc004ca0c(id, buf, len).  If the existing
 *   record already equals the requested NUL-terminated name, the write is
 *   skipped to avoid unnecessary flash wear.
 *
 * Stack frame (0x630 bytes, 8-byte aligned):
 *   sp+0x000..0x00f  o32 outgoing argument area
 *   sp+0x010..0x60f  1536-byte config buffer
 *   sp+0x610..0x620  saved $s0, $s1, $s3, $s4 and $ra
 *
 * MIPS32 big-endian, o32 ABI, no $gp/$pic/GOT assumptions.
 * Callee-saved registers used ($s0, $s1, $s3, $s4) and $ra are preserved.
 */
    .set noreorder
    .set noat
    .text
    .globl port_name_tlv_set
    .type port_name_tlv_set, @function
port_name_tlv_set:
    addiu   $sp, $sp, -0x630
    sw      $ra, 0x620($sp)
    sw      $s4, 0x61c($sp)
    sw      $s3, 0x618($sp)
    sw      $s1, 0x614($sp)
    sw      $s0, 0x610($sp)

    move    $s0, $a0            /* request_len pointer */
    move    $s1, $a1            /* request value pointer */

    /* Require request length 1..64. */
    lhu     $t0, 0($s0)
    beq     $t0, $zero, bad_len
    nop
    sltiu   $t0, $t0, 0x41      /* length <= 64 */
    beq     $t0, $zero, bad_len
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

    /* name_len = request_len - 1 (0..63); validate printable ASCII. */
    lhu     $t0, 0($s0)
    addiu   $s4, $t0, -1
    beq     $s4, $zero, name_ok
    nop
    addiu   $t1, $s1, 1
    move    $t2, $s4
    addiu   $t3, $zero, 0x20
    addiu   $t4, $zero, 0x7f
validate_name:
    lbu     $t5, 0($t1)
    sltu    $t6, $t5, $t3       /* byte < 0x20 */
    bne     $t6, $zero, bad_port
    nop
    sltu    $t6, $t5, $t4       /* byte < 0x7f (<= 0x7e) */
    beq     $t6, $zero, bad_port
    nop
    addiu   $t1, $t1, 1
    addiu   $t2, $t2, -1
    bne     $t2, $zero, validate_name
    nop
name_ok:

    /* Zero the 1536-byte local config buffer (384 words). */
    addiu   $t0, $sp, 0x10
    addiu   $t1, $zero, 384
zero_config:
    sw      $zero, 0($t0)
    addiu   $t0, $t0, 4
    addiu   $t1, $t1, -1
    bne     $t1, $zero, zero_config
    nop

    /* Read config item 1039 (0x040f), all 1536 bytes. */
    addiu   $a0, $zero, 1039
    addiu   $a1, $sp, 0x10
    addiu   $a2, $zero, 1536
    jal     0xc004c8dc
    nop
    bne     $v0, $zero, config_fail
    nop

    /* record = buffer + (port - 1) * 64. */
    addiu   $t0, $s3, -1
    sll     $t0, $t0, 6
    addiu   $t1, $sp, 0x10
    addu    $t8, $t1, $t0

    /* Compare existing NUL-terminated record with requested name + NUL. */
    addiu   $t1, $s1, 1         /* requested name bytes */
    move    $t2, $s4            /* remaining name bytes */
    move    $t3, $t8            /* existing record */
compare_loop:
    beq     $t2, $zero, compare_nul
    nop
    lbu     $t4, 0($t3)
    lbu     $t5, 0($t1)
    bne     $t4, $t5, needs_write
    nop
    addiu   $t3, $t3, 1
    addiu   $t1, $t1, 1
    addiu   $t2, $t2, -1
    b       compare_loop
    nop
compare_nul:
    lbu     $t4, 0($t3)
    bne     $t4, $zero, needs_write
    nop
    /* Existing record already equals requested name: skip flash write. */
    move    $v0, $zero
    b       epilogue
    nop

needs_write:
    /* Zero all 64 record bytes, then copy name bytes (NUL stays zero). */
    move    $t0, $t8
    addiu   $t1, $zero, 16
zero_record:
    sw      $zero, 0($t0)
    addiu   $t0, $t0, 4
    addiu   $t1, $t1, -1
    bne     $t1, $zero, zero_record
    nop
    addiu   $t0, $t8, 0
    addiu   $t1, $s1, 1
    move    $t2, $s4
    beq     $t2, $zero, copy_done
    nop
copy_loop:
    lbu     $t3, 0($t1)
    sb      $t3, 0($t0)
    addiu   $t0, $t0, 1
    addiu   $t1, $t1, 1
    addiu   $t2, $t2, -1
    bne     $t2, $zero, copy_loop
    nop
copy_done:
    /* Write config item 1039 (0x040f), all 1536 bytes. */
    addiu   $a0, $zero, 1039
    addiu   $a1, $sp, 0x10
    addiu   $a2, $zero, 1536
    jal     0xc004ca0c
    nop
    bne     $v0, $zero, config_fail
    nop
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
    lw      $ra, 0x620($sp)
    lw      $s4, 0x61c($sp)
    lw      $s3, 0x618($sp)
    lw      $s1, 0x614($sp)
    lw      $s0, 0x610($sp)
    jr      $ra
    addiu   $sp, $sp, 0x630
    .size port_name_tlv_set, .-port_name_tlv_set
