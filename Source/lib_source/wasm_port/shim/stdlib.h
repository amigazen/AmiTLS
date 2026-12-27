/* stdlib.h for the freestanding wasm32 build of Mbed TLS (atls_krt.c) */
#ifndef ATLS_SHIM_STDLIB_H
#define ATLS_SHIM_STDLIB_H

#include <stddef.h>

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1

void *malloc(size_t n);
void *calloc(size_t n, size_t m);
void free(void *p);
void abort(void) __attribute__((noreturn));

#endif
