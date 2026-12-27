/* SPDX-License-Identifier: GPL-2.0-only */
/* Android common module layout, completed by the device's arm64 linker header. */
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0) && defined(CONFIG_CFI_CLANG)
#include <asm/page.h>
#define CFI_ALIGNMENT ALIGN(PAGE_SIZE)
#else
#define CFI_ALIGNMENT
#endif
#if __has_include(<asm-generic/codetag.lds.h>)
#include <asm-generic/codetag.lds.h>
#endif

SECTIONS {
    /DISCARD/ : {
        *(.discard .discard.* .export_symbol)
#ifndef CONFIG_UNWIND_TABLES
        *(.eh_frame)
#endif
    }

    __ksymtab 0 : { *(SORT(___ksymtab+*)) }
    __ksymtab_gpl 0 : { *(SORT(___ksymtab_gpl+*)) }
    __kcrctab 0 : { *(SORT(___kcrctab+*)) }
    __kcrctab_gpl 0 : { *(SORT(___kcrctab_gpl+*)) }
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
    __ksymtab_unused 0 : { *(SORT(___ksymtab_unused+*)) }
    __ksymtab_unused_gpl 0 : { *(SORT(___ksymtab_unused_gpl+*)) }
    __ksymtab_gpl_future 0 : { *(SORT(___ksymtab_gpl_future+*)) }
    __kcrctab_unused 0 : { *(SORT(___kcrctab_unused+*)) }
    __kcrctab_unused_gpl 0 : { *(SORT(___kcrctab_unused_gpl+*)) }
    __kcrctab_gpl_future 0 : { *(SORT(___kcrctab_gpl_future+*)) }
#else
    .ctors 0 : ALIGN(8) { *(SORT(.ctors.*)) *(.ctors) }
#endif
    .init_array 0 : ALIGN(8) { *(SORT(.init_array.*)) *(.init_array) }
    .altinstructions 0 : ALIGN(8) { KEEP(*(.altinstructions)) }
    __bug_table 0 : ALIGN(8) { KEEP(*(__bug_table)) }
    __jump_table 0 : ALIGN(8) { KEEP(*(__jump_table)) }
    __patchable_function_entries : { *(__patchable_function_entries) }
#ifdef CONFIG_ARCH_USES_CFI_TRAPS
    __kcfi_traps : { KEEP(*(.kcfi_traps)) }
#endif

#if defined(CONFIG_LTO_CLANG) || defined(CONFIG_CRYPTO_FIPS140_MERGE_MOD_SECTIONS) || \
    LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    .bss : { *(.bss .bss.[0-9a-zA-Z_]* .bss..L*) }
    .data : { *(.data .data.[0-9a-zA-Z_]* .data..L*) }
    .rodata : {
        *(.rodata.._start)
        *(.rodata .rodata.[0-9a-zA-Z_]* .rodata..L*)
        *(.rodata.._end)
    }
    .text : CFI_ALIGNMENT {
        *(.text.._start)
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0) && defined(CONFIG_CFI_CLANG)
        *(.text.__cfi_check)
#endif
        *(.text .text.[0-9a-zA-Z_]*)
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
        __cfi_jt_start = .;
        *(.text..L.cfi.jumptable .text..L.cfi.jumptable.*)
        __cfi_jt_end = .;
#elif LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
        *(.text..L.cfi*)
#endif
        *(.text.._end)
        *(.text.._fips140_unchecked)
    }
#endif
#ifdef MOD_SEPARATE_CODETAG_SECTIONS
    MOD_SEPARATE_CODETAG_SECTIONS()
#endif
}

/* Defines PLTs and, with CONFIG_UNWIND_TABLES, .init.eh_frame for dynamic SCS. */
#include <asm/module.lds.h>
