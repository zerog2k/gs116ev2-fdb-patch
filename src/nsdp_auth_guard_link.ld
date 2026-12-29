OUTPUT_ARCH(mips)
ENTRY(nsdp_auth_v2_set)
SECTIONS
{
  . = 0xc0165030;
  .text : { *(.text) *(.text.*) }
  /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) *(.gnu*) *(.data*) *(.bss*) }
}
