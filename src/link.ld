OUTPUT_ARCH(mips)
ENTRY(fdb_tlv_get)
SECTIONS
{
  . = 0xc0164a00;
  .text : { *(.text) *(.text.*) }
  /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) *(.gnu*) *(.data*) *(.bss*) }
}
