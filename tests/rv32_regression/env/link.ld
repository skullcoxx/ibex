OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS
{
    . = 0x80;

    .text.init : {
        KEEP(*(.text.init))
    }

    .text : {
        *(.text)
        *(.text.*)
    }

    .rodata : {
        *(.rodata)
        *(.rodata.*)
    }

    .data : {
        *(.data)
        *(.data.*)
    }

    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
    }

    .signature : {
        . = ALIGN(4);
        begin_signature = .;
        *(.signature)
        . = ALIGN(4);
        end_signature = .;
    }

    _end = .;
}
