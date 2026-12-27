/* time.h for the freestanding wasm32 build of Mbed TLS (atls_krt.c) */
#ifndef ATLS_SHIM_TIME_H
#define ATLS_SHIM_TIME_H

#include <stddef.h>

typedef long long time_t;

struct tm
{
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
};

time_t time(time_t *t);

#endif
