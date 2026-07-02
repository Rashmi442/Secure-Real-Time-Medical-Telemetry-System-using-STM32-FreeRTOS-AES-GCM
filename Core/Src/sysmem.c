/**
 ******************************************************************************
 * @file    sysmem.c
 * @brief   STM32CubeIDE Minimal System Memory Calls File
 ******************************************************************************
 */

#include <errno.h>
#include <stdint.h>
#include <sys/unistd.h>

/* Symbols defined in the linker script */
extern char _end;      /* end of bss */
extern char _estack;   /* top of stack */

static char *heap_end = 0;

/**
 * @brief _sbrk() allocates memory from the heap.
 * Used by malloc(), calloc(), etc.
 */
void *_sbrk(ptrdiff_t incr)
{
    char *prev_heap_end;

    if (heap_end == 0)
    {
        heap_end = &_end;
    }

    prev_heap_end = heap_end;

    /* Check for heap/stack collision */
    if ((heap_end + incr) > &_estack)
    {
        errno = ENOMEM;
        return (void *)-1;
    }

    heap_end += incr;

    return (void *)prev_heap_end;
}
