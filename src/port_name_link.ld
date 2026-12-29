OUTPUT_ARCH(mips)
ENTRY(port_name_tlv_get)
SECTIONS
{
  . = 0xc0164d00;
  .text : { *(.text) *(.text.*) }
  /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) *(.gnu*) *(.data*) *(.bss*) }
}
