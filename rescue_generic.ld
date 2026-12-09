SECTIONS
{
	. = BASE;
	.blob : {
		*(.text.entry)
		*(.text*)
		*(.rodata*)
		. = ALIGN(8);
		*(.data.cfg)
		*(.data*)
		*(.sdata*)
		*(.bss*)
		*(.sbss*)
		*(COMMON)
		. = ALIGN(8);
		LONG(0x52455343)   /* "CSER" end marker, keeps .bss inside the binary */
		LONG(0x444e4521)
	}
	/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.note*) *(.ARM.attributes) *(.eh_frame*) }
}
