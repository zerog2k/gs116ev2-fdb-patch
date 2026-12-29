OUTPUT_ARCH(mips)
ENTRY(port_name_tlv_set)
SECTIONS
{
  . = 0xc0164e30;
  .text : { *(.text) *(.text.*) }
  /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) *(.gnu*) *(.data*) *(.bss*) }
}
