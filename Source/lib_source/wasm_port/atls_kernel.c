/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright 2026 amigazen project
 *
 * atls_kernel.c - the TLS client as a WARP kernel (Mbed TLS for wasm32)
 *
 * See atls_kabi.h for the exports and mbedtls_port/atls_mbedtls.c for the
 * 68k engine this mirrors: the same configuration, verification policy and
 * peer certificate fields.
 *
 * The BIO callbacks only move bytes to and from the mapped call buffers.
 * With no input left they return WANT_READ, with no output room WANT_WRITE,
 * and Mbed TLS keeps its place until the next atls_k_step().  The mapped
 * addresses are valid for one call, so K.in and K.out are cleared before
 * every return.
 */

#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS

#include "warpkernel.h"
#include "atls_kabi.h"
#include "atls_krt.h"

#include <string.h>

#include <psa/crypto.h>
#include <mbedtls/platform.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/private/sha256.h>

#define K_ALPN_LIST 8

struct Kernel
{
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config  conf;
    mbedtls_x509_crt    chain;
    int                 ssl_init;
    int                 conf_init;
    int                 chain_init;
    wk_u32              chain_count;
    int                 psa_ready;
    int                 sticky;     /* an error found after data was returned */

    const wk_u8        *in;
    wk_u32              in_len;
    wk_u32              in_pos;
    wk_u8              *out;
    wk_u32              out_cap;
    wk_u32              out_len;

    char                host[ATLS_K_HOST_MAX + 1];
    char                alpn[ATLS_K_ALPN_MAX + 1];
    const char         *alpn_list[K_ALPN_LIST + 1];
};

static struct Kernel K;

/* ------------------------------------------------------------------ */
/* Random generator seed                                               */
/* ------------------------------------------------------------------ */

/*
 * A kernel cannot reach an entropy source, so the 68k half passes a seed for
 * each connection.  It is hashed into Pool, and Mbed TLS's entropy requests
 * are answered with hashes of Pool and a counter.  Pool itself is then
 * replaced the same way, so an earlier answer cannot be worked out from a
 * later state.
 */
static wk_u8 Pool[32];
static wk_u32 PoolCount;
static int PoolSeeded;

static int pool_hash(wk_u8 *out, const wk_u8 *extra, wk_u32 len, wk_u8 tag)
{
    mbedtls_sha256_context h;
    wk_u8 c[5];
    int r;

    PoolCount++;
    warp_store_be32(c, PoolCount);
    c[4] = tag;
    mbedtls_sha256_init(&h);
    r = mbedtls_sha256_starts(&h, 0);
    if (r == 0)
        r = mbedtls_sha256_update(&h, Pool, sizeof(Pool));
    if (r == 0)
        r = mbedtls_sha256_update(&h, c, sizeof(c));
    if (r == 0 && len != 0)
        r = mbedtls_sha256_update(&h, extra, len);
    if (r == 0)
        r = mbedtls_sha256_finish(&h, out);
    mbedtls_sha256_free(&h);
    return r;
}

static int pool_stir(const wk_u8 *extra, wk_u32 len)
{
    wk_u8 next[32];
    int r;

    r = pool_hash(next, extra, len, 1);
    if (r == 0)
        memcpy(Pool, next, sizeof(Pool));
    mbedtls_platform_zeroize(next, sizeof(next));
    return r;
}

/* MBEDTLS_PSA_DRIVER_GET_ENTROPY */
int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags,
    size_t *estimate_bits, unsigned char *output, size_t output_size)
{
    wk_u8 block[32];
    size_t left;
    size_t n;
    int r;

    (void)flags;
    if (!PoolSeeded)
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    r = 0;
    left = output_size;
    while (r == 0 && left != 0)
    {
        r = pool_hash(block, 0, 0, 2);
        n = (left < sizeof(block)) ? left : sizeof(block);
        if (r == 0)
            memcpy(output, block, n);
        output += n;
        left -= n;
    }
    mbedtls_platform_zeroize(block, sizeof(block));
    if (r == 0)
        r = pool_stir(0, 0);
    if (r != 0)
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    *estimate_bits = output_size * 8;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Results                                                             */
/* ------------------------------------------------------------------ */

static void info_clear(wk_u8 *info)
{
    memset(info, 0, ATLS_K_INFO);
}

/* Turn an Mbed TLS result into a status, with its detail in info */
static int classify(int r, wk_u8 *info)
{
    int status;

    switch (r)
    {
    case 0:
        return ATLS_K_OK;
    case MBEDTLS_ERR_SSL_WANT_READ:
        return ATLS_K_WANT_READ;
    case MBEDTLS_ERR_SSL_WANT_WRITE:
        return ATLS_K_WANT_WRITE;
    case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
    case MBEDTLS_ERR_SSL_CONN_EOF:
        status = ATLS_K_CLOSED;
        break;
    case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED:
        status = ATLS_K_VERIFY;
        r = (int)mbedtls_ssl_get_verify_result(&K.ssl);
        break;
    case PSA_ERROR_INSUFFICIENT_MEMORY:
        status = ATLS_K_NOMEM;
        break;
    default:
        status = ATLS_K_FAIL;
        break;
    }
    warp_store_be32(info + ATLS_KI_DETAIL, (wk_u32)r);
    return status;
}

/* ------------------------------------------------------------------ */
/* BIO callbacks                                                       */
/* ------------------------------------------------------------------ */

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    wk_u32 room;

    (void)ctx;
    if (K.out == 0)
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    room = K.out_cap - K.out_len;
    if (room == 0)
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    if (len > room)
        len = room;
    memcpy(K.out + K.out_len, buf, len);
    K.out_len += (wk_u32)len;
    return (int)len;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    wk_u32 have;

    (void)ctx;
    if (K.in == 0)
        return MBEDTLS_ERR_SSL_WANT_READ;
    have = K.in_len - K.in_pos;
    if (have == 0)
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (len > have)
        len = have;
    memcpy(buf, K.in + K.in_pos, len);
    K.in_pos += (wk_u32)len;
    return (int)len;
}

/* ------------------------------------------------------------------ */
/* Connection setup                                                    */
/* ------------------------------------------------------------------ */

static void conn_free(void)
{
    if (K.ssl_init)
    {
        mbedtls_ssl_free(&K.ssl);
        K.ssl_init = 0;
    }
    if (K.conf_init)
    {
        mbedtls_ssl_config_free(&K.conf);
        K.conf_init = 0;
    }
    K.sticky = 0;
}

static void chain_free(void)
{
    if (K.chain_init)
    {
        mbedtls_x509_crt_free(&K.chain);
        K.chain_init = 0;
    }
    K.chain_count = 0;
}

WARP_EXPORT(atls_k_init)
int atls_k_init(const wk_u8 *seed, wk_u32 seedlen, wk_u32 secs, wk_u32 ms,
    wk_u8 *info)
{
    int r;

    info_clear(info);
    krt_set_time(secs, ms);
    if (seed == 0 || seedlen < ATLS_K_SEED)
        return classify(PSA_ERROR_INSUFFICIENT_ENTROPY, info);
    r = pool_stir(seed, seedlen);
    if (r != 0)
        return classify(r, info);
    PoolSeeded = 1;
    if (!K.psa_ready)
    {
        r = (int)psa_crypto_init();
        if (r == 0)
            K.psa_ready = 1;
    }
    else
    {
        /* A context used again: bring the new seed in before any key. */
        r = (int)psa_random_reseed(0, 0);
    }
    return classify(r, info);
}

/*
 * PEM to DER.  Certificates are public, so a table decode is used instead of
 * Mbed TLS's constant-time base64: see atls_mbedtls_trust.c.
 */
static wk_u8 B64[256];
static int B64Ready;

static void b64_init(void)
{
    static const char digits[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i;

    memset(B64, 0xFF, sizeof(B64));
    for (i = 0; i < 64; i++)
        B64[(wk_u8)digits[i]] = (wk_u8)i;
    B64Ready = 1;
}

/* Decode src[0..len) into dst, skipping whitespace; -1 on bad input */
static wk_s32 b64_decode(const wk_u8 *src, wk_u32 len, wk_u8 *dst)
{
    wk_u32 acc;
    wk_s32 out;
    int bits;
    wk_u8 v;
    wk_u8 c;

    acc = 0;
    bits = 0;
    out = 0;
    while (len-- != 0)
    {
        c = *src++;
        if (c == '=')
            break;
        v = B64[c];
        if (v == 0xFF)
        {
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
                continue;
            return -1;
        }
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            dst[out++] = (wk_u8)(acc >> bits);
        }
    }
    return out;
}

static const wk_u8 *find_tag(const wk_u8 *p, const wk_u8 *end,
    const char *tag, wk_u32 n)
{
    while ((wk_u32)(end - p) >= n)
    {
        if (*p == (wk_u8)tag[0] && memcmp(p, tag, n) == 0)
            return p;
        p++;
    }
    return 0;
}

WARP_EXPORT(atls_k_trust)
int atls_k_trust(const wk_u8 *pem, wk_u32 len, wk_u8 *info)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char endtag[] = "-----END CERTIFICATE-----";
    const wk_u8 *p;
    const wk_u8 *end;
    const wk_u8 *b;
    const wk_u8 *e;
    wk_u8 *der;
    wk_u32 cap;
    wk_s32 n;
    int r;
    int last;

    info_clear(info);
    if (!B64Ready)
        b64_init();
    /* No connection may still point at the certificates being replaced. */
    conn_free();
    chain_free();
    mbedtls_x509_crt_init(&K.chain);
    K.chain_init = 1;

    der = 0;
    cap = 0;
    last = MBEDTLS_ERR_X509_INVALID_FORMAT;
    p = pem;
    end = pem + len;
    for (;;)
    {
        b = find_tag(p, end, begin, sizeof(begin) - 1);
        if (b == 0)
            break;
        b += sizeof(begin) - 1;
        e = find_tag(b, end, endtag, sizeof(endtag) - 1);
        if (e == 0)
            break;
        p = e + sizeof(endtag) - 1;
        if ((wk_u32)(e - b) > cap)
        {
            mbedtls_free(der);
            cap = (wk_u32)(e - b) + 64;
            der = (wk_u8 *)mbedtls_calloc(1, cap);
            if (der == 0)
            {
                chain_free();
                return classify(PSA_ERROR_INSUFFICIENT_MEMORY, info);
            }
        }
        n = b64_decode(b, (wk_u32)(e - b), der);
        if (n <= 0)
            continue;
        r = mbedtls_x509_crt_parse_der(&K.chain, der, (size_t)n);
        if (r == PSA_ERROR_INSUFFICIENT_MEMORY)
        {
            mbedtls_free(der);
            chain_free();
            return classify(r, info);
        }
        /* A bundle with some unparsable entries keeps the rest. */
        if (r == 0)
            K.chain_count++;
        else
            last = r;
    }
    mbedtls_free(der);
    warp_store_be32(info + ATLS_KI_COUNT, K.chain_count);
    if (K.chain_count == 0)
    {
        chain_free();
        return classify(last, info);
    }
    return ATLS_K_OK;
}

/* Split "h2,http/1.1" into the NULL-terminated list Mbed TLS keeps */
static int alpn_split(void)
{
    char *p;
    int n;

    n = 0;
    p = K.alpn;
    while (*p != '\0' && n < K_ALPN_LIST)
    {
        while (*p == ' ' || *p == ',')
            p++;
        if (*p == '\0')
            break;
        K.alpn_list[n++] = p;
        while (*p != '\0' && *p != ',')
            p++;
        if (*p == ',')
            *p++ = '\0';
    }
    K.alpn_list[n] = 0;
    return n;
}

WARP_EXPORT(atls_k_setup)
int atls_k_setup(const wk_u8 *host, wk_u32 hostlen, const wk_u8 *alpn,
    wk_u32 alpnlen, wk_u32 verify, wk_u32 secs, wk_u32 ms, wk_u8 *info)
{
    int r;

    info_clear(info);
    krt_set_time(secs, ms);
    conn_free();
    if (host == 0 || hostlen == 0 || hostlen > ATLS_K_HOST_MAX)
        return ATLS_K_BADHOST;
    if (alpnlen > ATLS_K_ALPN_MAX)
        return classify(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, info);
    memcpy(K.host, host, hostlen);
    K.host[hostlen] = '\0';
    if (alpn != 0 && alpnlen != 0)
        memcpy(K.alpn, alpn, alpnlen);
    else
        alpnlen = 0;
    K.alpn[alpnlen] = '\0';

    mbedtls_ssl_config_init(&K.conf);
    K.conf_init = 1;
    r = mbedtls_ssl_config_defaults(&K.conf, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (r != 0)
        return classify(r, info);
    if (verify == 0)
    {
        mbedtls_ssl_conf_authmode(&K.conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    else
    {
        if (K.chain_count == 0)
            return classify(MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED, info);
        mbedtls_ssl_conf_authmode(&K.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&K.conf, &K.chain, 0);
    }
    if (alpn_split() != 0)
    {
        r = mbedtls_ssl_conf_alpn_protocols(&K.conf, K.alpn_list);
        if (r != 0)
            return classify(r, info);
    }

    mbedtls_ssl_init(&K.ssl);
    K.ssl_init = 1;
    r = mbedtls_ssl_setup(&K.ssl, &K.conf);
    if (r != 0)
        return classify(r, info);
    r = mbedtls_ssl_set_hostname(&K.ssl, K.host);
    if (r == PSA_ERROR_INSUFFICIENT_MEMORY)
        return classify(r, info);
    if (r != 0)
    {
        classify(r, info);
        return ATLS_K_BADHOST;
    }
    mbedtls_ssl_set_bio(&K.ssl, 0, bio_send, bio_recv, 0);
    return ATLS_K_OK;
}

WARP_EXPORT(atls_k_reset)
void atls_k_reset(void)
{
    conn_free();
    mbedtls_platform_zeroize(K.host, sizeof(K.host));
}

/* ------------------------------------------------------------------ */
/* Running the connection                                              */
/* ------------------------------------------------------------------ */

/* Decrypt until data is full or a new record is needed */
static int do_read(wk_u8 *data, wk_u32 len, wk_u32 *count, wk_u32 *flags)
{
    wk_u32 total;
    int r;

    total = 0;
    r = 0;
    while (total < len)
    {
        r = mbedtls_ssl_read(&K.ssl, data + total, len - total);
        if (r > 0)
        {
            total += (wk_u32)r;
            r = 0;
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
        {
            r = 0;
            continue;
        }
        if (r == 0)
            r = MBEDTLS_ERR_SSL_CONN_EOF;
        break;
    }
    if (r == MBEDTLS_ERR_SSL_WANT_READ)
        *flags |= ATLS_KF_DRAINED;
    *count = total;
    if (total == 0)
        return r;
    /* The data goes out first; a real error is reported by the next call. */
    if (r != 0 && r != MBEDTLS_ERR_SSL_WANT_READ &&
        r != MBEDTLS_ERR_SSL_WANT_WRITE)
        K.sticky = r;
    return 0;
}

/* Encrypt whole records while the out buffer has room for one */
static int do_write(const wk_u8 *data, wk_u32 len, wk_u32 *count)
{
    wk_u32 total;
    int r;

    total = 0;
    r = MBEDTLS_ERR_SSL_WANT_WRITE;
    while (total < len && K.out_cap - K.out_len >= ATLS_K_OUT_ROOM)
    {
        r = mbedtls_ssl_write(&K.ssl, data + total, len - total);
        if (r <= 0)
            break;
        total += (wk_u32)r;
        r = 0;
    }
    *count = total;
    if (total == 0)
        return r;
    if (r != 0 && r != MBEDTLS_ERR_SSL_WANT_READ &&
        r != MBEDTLS_ERR_SSL_WANT_WRITE)
        K.sticky = r;
    return 0;
}

WARP_EXPORT(atls_k_step)
int atls_k_step(wk_u32 op, const wk_u8 *in, wk_u32 inlen, wk_u8 *out,
    wk_u32 outcap, wk_u8 *data, wk_u32 datalen, wk_u32 secs, wk_u32 ms,
    wk_u8 *info)
{
    wk_u32 count;
    wk_u32 flags;
    int status;
    int r;

    info_clear(info);
    krt_set_time(secs, ms);
    if (!K.ssl_init)
        return classify(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, info);

    K.in = in;
    K.in_len = (in != 0) ? inlen : 0;
    K.in_pos = 0;
    K.out = out;
    K.out_cap = (out != 0) ? outcap : 0;
    K.out_len = 0;
    count = 0;
    flags = 0;

    if (K.sticky != 0)
    {
        r = K.sticky;
        K.sticky = 0;
    }
    else
    {
        switch (op)
        {
        case ATLS_K_OP_HANDSHAKE:
            r = mbedtls_ssl_handshake(&K.ssl);
            if (r == MBEDTLS_ERR_SSL_WANT_READ)
                flags |= ATLS_KF_DRAINED;
            break;
        case ATLS_K_OP_READ:
            if (data == 0 || datalen == 0)
                r = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
            else
                r = do_read(data, datalen, &count, &flags);
            break;
        case ATLS_K_OP_WRITE:
            if (data == 0 || datalen == 0)
                r = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
            else
                r = do_write(data, datalen, &count);
            break;
        default:
            r = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
            break;
        }
    }

    status = classify(r, info);
    warp_store_be32(info + ATLS_KI_CONSUMED, K.in_pos);
    warp_store_be32(info + ATLS_KI_PRODUCED, K.out_len);
    warp_store_be32(info + ATLS_KI_COUNT, count);
    warp_store_be32(info + ATLS_KI_PENDING,
        (wk_u32)mbedtls_ssl_get_bytes_avail(&K.ssl));
    warp_store_be32(info + ATLS_KI_FLAGS, flags);

    K.in = 0;
    K.in_len = 0;
    K.in_pos = 0;
    K.out = 0;
    K.out_cap = 0;
    K.out_len = 0;
    return status;
}

/* ------------------------------------------------------------------ */
/* Peer certificate                                                    */
/* ------------------------------------------------------------------ */

/* Append s and its NUL; a string that does not fit is left empty */
static wk_u32 put_str(wk_u8 *dst, wk_u32 cap, wk_u32 at, const char *s)
{
    wk_u32 n;

    n = (wk_u32)strlen(s) + 1;
    if (at + n > cap)
    {
        if (at < cap)
            dst[at++] = '\0';
        return at;
    }
    memcpy(dst + at, s, n);
    return at + n;
}

static wk_u32 put_time(wk_u8 *dst, wk_u32 cap, wk_u32 at,
    const mbedtls_x509_time *t)
{
    char buf[32];

    mbedtls_snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
        t->year, t->mon, t->day, t->hour, t->min, t->sec);
    return put_str(dst, cap, at, buf);
}

/* The CN= value of a DN string from mbedtls_x509_dn_gets() */
static void get_cn(const char *dn, char *out, wk_u32 cap)
{
    const char *p;
    wk_u32 n;

    out[0] = '\0';
    for (p = dn; *p != '\0'; p++)
    {
        if (p[0] == 'C' && p[1] == 'N' && p[2] == '=' &&
            (p == dn || p[-1] == ' ' || p[-1] == ','))
        {
            p += 3;
            n = 0;
            while (*p != '\0' && *p != ',' && n < cap - 1)
            {
                if (*p == '\\' && p[1] != '\0')
                    p++;
                out[n++] = *p++;
            }
            out[n] = '\0';
            return;
        }
    }
}

WARP_EXPORT(atls_k_peer)
int atls_k_peer(wk_u8 *text, wk_u32 cap, wk_u8 *info)
{
    const mbedtls_x509_crt *crt;
    char buf[256];
    char cn[128];
    wk_u32 at;

    info_clear(info);
    if (!K.ssl_init || text == 0)
        return classify(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, info);
    crt = mbedtls_ssl_get_peer_cert(&K.ssl);
    if (crt == 0)
        return ATLS_K_OK;       /* COUNT stays 0: no certificate */

    at = 0;
    cn[0] = '\0';
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->subject) < 0)
        buf[0] = '\0';
    get_cn(buf, cn, sizeof(cn));
    at = put_str(text, cap, at, buf);
    if (mbedtls_x509_dn_gets(buf, sizeof(buf), &crt->issuer) < 0)
        buf[0] = '\0';
    at = put_str(text, cap, at, buf);
    at = put_str(text, cap, at, cn);
    at = put_time(text, cap, at, &crt->valid_from);
    at = put_time(text, cap, at, &crt->valid_to);
    if (mbedtls_x509_serial_gets(buf, sizeof(buf), &crt->serial) < 0)
        buf[0] = '\0';
    at = put_str(text, cap, at, buf);

    warp_store_be32(info + ATLS_KI_COUNT, at);
    warp_store_be32(info + ATLS_KI_DETAIL,
        (wk_u32)mbedtls_ssl_get_verify_result(&K.ssl));
    return ATLS_K_OK;
}
