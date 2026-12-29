ENTRY(_start)

PHDRS
{
    rx      PT_LOAD FILEHDR PHDRS FLAGS(5); /* R | X */
    rw      PT_LOAD FLAGS(6); /* R | W */
    dynamic PT_DYNAMIC FLAGS(6);
    relro   PT_GNU_RELRO FLAGS(4); /* R */
}

SECTIONS
{
    . = 0x0 + SIZEOF_HEADERS;

    .hash          : { *(.hash) } :rx
    .gnu.hash      : { *(.gnu.hash) } :rx
    .dynsym        : { *(.dynsym) } :rx
    .dynstr        : { *(.dynstr) } :rx
    .relr.dyn      : { *(.relr.dyn) } :rx
    .rela.dyn      : { *(.rela.dyn) } :rx
    .rela.plt      : { *(.rela.plt) } :rx

    .text ALIGN(4K) :
    {
        *(.text .text.*)
    } :rx

    .rodata ALIGN(4K) :
    {
        *(.rodata .rodata.*)
    } :rx

    . = ALIGN(4K);
    .data.rel.ro :
    {
        *(.data.rel.ro .data.rel.ro.*)
    } :rw :relro

    .dynamic :
    {
        *(.dynamic)
    } :rw :dynamic :relro

    .got :
    {
        *(.got .got.*)
    } :rw :relro

    . = ALIGN(4K);
    .data :
    {
        *(.data .data.*)
    } :rw

    .bss :
    {
        *(.bss .bss.*)
        *(COMMON)
    } :rw

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
    }
}
