/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_wasm_entropy.c - seed for the WARP engine's random generator
 *
 * The method is the AC build's (mbedtls_port/atls_mbedtls_platform.c):
 * timer.device EClock jitter mixed with system state.  Here it is collected
 * on the 68k and passed to atls_k_init(), where SHA-256 stirs it into the
 * pool that seeds Mbed TLS's CTR-DRBG.
 *
 * The samples are only as unpredictable as the machine's timing.  Emulation
 * can make that more regular than real hardware, which is why the pool here
 * is never reset while the library is loaded and every connection adds to
 * it, rather than each seed standing alone.
 */

#include <exec/types.h>
#include <exec/memory.h>
#include <exec/execbase.h>
#include <exec/io.h>
#include <devices/timer.h>
#include <dos/dos.h>

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/timer.h>

#include "private/atls_internal.h"
#include "atls_wasm.h"

extern struct ExecBase *SysBase;
extern struct DosLibrary *DOSBase;

struct Device *TimerBase = NULL;

static struct timerequest *atls_we_req = NULL;
static ULONG atls_we_pool[8];

BOOL
atls_wa_entropy_open(VOID)
{
    atls_we_req = (struct timerequest *)AllocVec(sizeof(*atls_we_req),
        MEMF_PUBLIC | MEMF_CLEAR);
    if (atls_we_req == NULL) {
        return FALSE;
    }
    if (OpenDevice((STRPTR)TIMERNAME, UNIT_ECLOCK,
            (struct IORequest *)atls_we_req, 0) != 0) {
        FreeVec(atls_we_req);
        atls_we_req = NULL;
        return FALSE;
    }
    TimerBase = atls_we_req->tr_node.io_Device;
    return TRUE;
}

VOID
atls_wa_entropy_close(VOID)
{
    if (atls_we_req != NULL) {
        CloseDevice((struct IORequest *)atls_we_req);
        FreeVec(atls_we_req);
        atls_we_req = NULL;
    }
    TimerBase = NULL;
}

static ULONG
atls_we_mix(ULONG h, ULONG v)
{
    h ^= v;
    h *= 0x9E3779B1UL;
    return (h << 13) | (h >> 19);
}

/*
 * Fill out with len bytes.  Each folds 16 samples of EClock timing around a
 * data-dependent busy loop: interrupts, DMA cycle stealing and the other
 * tasks make the low EClock bits unpredictable.  The caller holds
 * atb_GlobalSema, which guards the pool.
 */
VOID
atls_wa_entropy(UBYTE *out, ULONG len)
{
    struct EClockVal ev;
    struct DateStamp ds;
    ULONG h;
    ULONG t0;
    ULONG spin;
    ULONG k;
    ULONG i;
    int j;

    h = atls_we_pool[0];
    DateStamp(&ds);
    h = atls_we_mix(h, (ULONG)ds.ds_Days);
    h = atls_we_mix(h, (ULONG)ds.ds_Minute);
    h = atls_we_mix(h, (ULONG)ds.ds_Tick);
    h = atls_we_mix(h, (ULONG)FindTask(NULL));
    h = atls_we_mix(h, (ULONG)AvailMem(MEMF_ANY));
    h = atls_we_mix(h, (ULONG)AvailMem(MEMF_ANY | MEMF_LARGEST));
    h = atls_we_mix(h, (ULONG)SysBase->IdleCount);
    h = atls_we_mix(h, (ULONG)SysBase->DispCount);
    h = atls_we_mix(h, (ULONG)out);

    for (i = 0; i < len; i++) {
        h = atls_we_mix(h, atls_we_pool[i & 7]);
        for (j = 0; j < 16; j++) {
            ReadEClock(&ev);
            t0 = ev.ev_lo;
            h = atls_we_mix(h, t0);
            spin = (h & 15) + 3;
            for (k = 0; k < spin; k++) {
                h = atls_we_mix(h, k);
            }
            ReadEClock(&ev);
            h = atls_we_mix(h, ev.ev_lo - t0);
            h = atls_we_mix(h, ev.ev_hi);
        }
        atls_we_pool[i & 7] ^= h;
        out[i] = (UBYTE)(h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24));
    }
    atls_we_pool[0] ^= atls_we_mix(h, len);
}
