OUTPUT_ARCH(mips)
ENTRY(nsdp_parser_guard)
SECTIONS
{
  . = 0xc01650b0;
  .text : { *(.text) *(.text.*) }
  /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) *(.gnu*) *(.data*) *(.bss*) }
}
