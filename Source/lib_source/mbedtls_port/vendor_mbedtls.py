#!/usr/bin/env python3
"""Vendor Mbed TLS into third_party/mbedtls for the AC build of amitls.library.

    python3 mbedtls_port/vendor_mbedtls.py [/path/to/mbedtls]

Run on the development host (not needed on the Amiga) from
Source/lib_source.  The default checkout is ../../../../mbedtls (ToolChain/
mbedtls next to ToolChain/github/AmiTLS).  The script:

  * copies the C sources in SOURCES (the units that produce code with
    config-amitls.h / crypto-config-amitls.h) and every header in the
    Mbed TLS / TF-PSA-Crypto include and private-header directories into
    third_party/mbedtls, replacing what was there;
  * copies the licence files and records the checkout's version;
  * writes mbedtls_port/mbedtls_sources.mk, the object list and vpath that
    makefile.ac includes (GNU make, so the Amiga build needs no Python);
  * puts #if !defined(ATLS_ASM_BIGNUM) round the functions in ASM_FUNCS,
    which mbedtls_port/atls_bignum.i implements in 680x0 code.
    "vendor_mbedtls.py --guard-only" does only this, to the vendored copy.

Change SOURCES when the configuration grows: a unit that compiles to no
code under the amitls config is left out to keep the Amiga build short.
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIBSRC = os.path.dirname(HERE)
DEST = os.path.join(LIBSRC, 'third_party', 'mbedtls')
MK = os.path.join(HERE, 'mbedtls_sources.mk')

SOURCES = [
    'tf-psa-crypto/core/psa_crypto.c',
    'tf-psa-crypto/core/psa_crypto_client.c',
    'tf-psa-crypto/core/psa_crypto_driver_wrappers_no_static.c',
    'tf-psa-crypto/core/psa_crypto_random.c',
    'tf-psa-crypto/core/psa_crypto_slot_management.c',
    'tf-psa-crypto/core/psa_util.c',
    'tf-psa-crypto/drivers/builtin/src/aes.c',
    'tf-psa-crypto/drivers/builtin/src/bignum.c',
    'tf-psa-crypto/drivers/builtin/src/bignum_core.c',
    'tf-psa-crypto/drivers/builtin/src/block_cipher.c',
    'tf-psa-crypto/drivers/builtin/src/chacha20.c',
    'tf-psa-crypto/drivers/builtin/src/chachapoly.c',
    'tf-psa-crypto/drivers/builtin/src/ctr_drbg.c',
    'tf-psa-crypto/drivers/builtin/src/ecdsa.c',
    'tf-psa-crypto/drivers/builtin/src/ecp.c',
    'tf-psa-crypto/drivers/builtin/src/ecp_curves.c',
    'tf-psa-crypto/drivers/builtin/src/entropy.c',
    'tf-psa-crypto/drivers/builtin/src/entropy_poll.c',
    'tf-psa-crypto/drivers/builtin/src/gcm.c',
    'tf-psa-crypto/drivers/builtin/src/poly1305.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_aead.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_cipher.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_ecp.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_hash.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_mac.c',
    'tf-psa-crypto/drivers/builtin/src/psa_crypto_rsa.c',
    'tf-psa-crypto/drivers/builtin/src/psa_util_internal.c',
    'tf-psa-crypto/drivers/builtin/src/rsa.c',
    'tf-psa-crypto/drivers/builtin/src/rsa_alt_helpers.c',
    'tf-psa-crypto/drivers/builtin/src/sha1.c',
    'tf-psa-crypto/drivers/builtin/src/sha256.c',
    'tf-psa-crypto/drivers/builtin/src/sha512.c',
    'tf-psa-crypto/extras/md.c',
    'tf-psa-crypto/extras/pk.c',
    'tf-psa-crypto/extras/pk_ecc.c',
    'tf-psa-crypto/extras/pk_rsa.c',
    'tf-psa-crypto/extras/pk_wrap.c',
    'tf-psa-crypto/extras/pkparse.c',
    'tf-psa-crypto/platform/platform.c',
    'tf-psa-crypto/platform/platform_util.c',
    'tf-psa-crypto/utilities/asn1parse.c',
    'tf-psa-crypto/utilities/asn1write.c',
    'tf-psa-crypto/utilities/base64.c',
    'tf-psa-crypto/utilities/constant_time.c',
    'tf-psa-crypto/utilities/oid.c',
    'tf-psa-crypto/utilities/pem.c',
    'library/mps_reader.c',
    'library/ssl_ciphersuites.c',
    'library/ssl_client.c',
    'library/ssl_msg.c',
    'library/ssl_tls.c',
    'library/ssl_tls12_client.c',
    'library/ssl_tls13_client.c',
    'library/ssl_tls13_generic.c',
    'library/ssl_tls13_keys.c',
    'library/x509.c',
    'library/x509_crt.c',
    'library/x509_oid.c',
]

# Directories whose headers are copied (recursively for the include trees).
HEADER_TREES = [
    'include',
    'tf-psa-crypto/include',
    'tf-psa-crypto/drivers/builtin/include',
    'tf-psa-crypto/drivers/pqcp/include',
]
HEADER_DIRS = [
    'library',
    'tf-psa-crypto/core',
    'tf-psa-crypto/dispatch',
    'tf-psa-crypto/drivers/builtin/src',
    'tf-psa-crypto/extras',
    'tf-psa-crypto/platform',
    'tf-psa-crypto/utilities',
]
LICENSES = ['LICENSE', 'tf-psa-crypto/LICENSE']

# Functions replaced by mbedtls_port/atls_bignum.i: (file, name).
BN_SRC = 'tf-psa-crypto/drivers/builtin/src/'
ASM_FUNCS = [(BN_SRC + 'bignum_core.c', 'mbedtls_mpi_core_' + n) for n in (
    'add', 'sub', 'add_if', 'lt_ct', 'cond_assign', 'cond_swap', 'mla')] + [
    (BN_SRC + 'ecp_curves.c', 'mbedtls_ecp_mod_p256_raw')]
GUARD = '#if !defined(ATLS_ASM_BIGNUM)\n'


def copy(src_root, rel):
    src = os.path.join(src_root, rel)
    dst = os.path.join(DEST, rel)
    if not os.path.isfile(src):
        sys.exit('missing %s' % src)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)


def version(src_root):
    def describe(path):
        try:
            return subprocess.check_output(
                ['git', 'describe', '--tags', '--always'],
                cwd=path, text=True).strip()
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            return 'unknown'

    mb = describe(src_root)
    psa = describe(os.path.join(src_root, 'tf-psa-crypto'))
    return mb, psa


def guard_asm_funcs():
    """#if !defined(ATLS_ASM_BIGNUM) ... #endif round each ASM_FUNCS
    definition in the vendored sources (with a MBEDTLS_STATIC_TESTABLE line
    before it).  A MBEDTLS_STATIC_TESTABLE (static) forward declaration
    becomes a plain one under ATLS_ASM_BIGNUM, as the 680x0 code is
    external.  Guards already there are kept."""
    for rel in sorted(set(f for f, _ in ASM_FUNCS)):
        path = os.path.join(DEST, rel)
        text = open(path).read()
        for name in [n for f, n in ASM_FUNCS if f == rel]:
            m = re.search(r'^(MBEDTLS_STATIC_TESTABLE\n)?[a-z_]+ %s\([^;{]*\)\n\{'
                          % name, text, re.M)
            if not m:
                sys.exit('%s: no definition of %s' % (path, name))
            start = m.start()
            if not text[:start].endswith(GUARD):
                end = text.index('\n}\n', start) + 3
                text = (text[:start] + GUARD + text[start:end]
                        + '#endif /* ATLS_ASM_BIGNUM: mbedtls_port/atls_bignum.i */\n'
                        + text[end:])
            decl = re.search(r'^MBEDTLS_STATIC_TESTABLE\n([a-z_]+ %s\([^;{]*\);\n)'
                             % name, text, re.M)
            if decl and not text[:decl.start()].endswith('#else\n'):
                text = (text[:decl.start()] + '#if defined(ATLS_ASM_BIGNUM)\n'
                        + decl.group(1) + '#else\n' + decl.group(0) + '#endif\n'
                        + text[decl.end():])
        with open(path, 'w') as f:
            f.write(text)


def main():
    if sys.argv[1:] == ['--guard-only']:
        guard_asm_funcs()
        print('guarded %d functions' % len(ASM_FUNCS))
        return
    src_root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                               os.path.join(LIBSRC, '..', '..', '..', '..', 'mbedtls'))
    if not os.path.isfile(os.path.join(src_root, 'library', 'ssl_tls.c')):
        sys.exit('not an Mbed TLS checkout: %s' % src_root)
    if os.path.isdir(DEST):
        shutil.rmtree(DEST)
    n = 0
    for rel in SOURCES:
        copy(src_root, rel)
        n += 1
    for tree in HEADER_TREES:
        for dirpath, _, files in os.walk(os.path.join(src_root, tree)):
            for f in files:
                if f.endswith('.h'):
                    copy(src_root, os.path.relpath(os.path.join(dirpath, f), src_root))
                    n += 1
    for d in HEADER_DIRS:
        dpath = os.path.join(src_root, d)
        if not os.path.isdir(dpath):
            continue
        for f in sorted(os.listdir(dpath)):
            if f.endswith('.h'):
                copy(src_root, os.path.join(d, f))
                n += 1
    for rel in LICENSES:
        copy(src_root, rel)
    guard_asm_funcs()
    mb, psa = version(src_root)
    with open(os.path.join(DEST, 'VERSION'), 'w') as f:
        f.write('Mbed TLS %s\nTF-PSA-Crypto %s\n' % (mb, psa))
        f.write('Vendored by mbedtls_port/vendor_mbedtls.py; '
                'configuration in mbedtls_port/config-amitls.h and '
                'crypto-config-amitls.h.\n')

    dirs = []
    for rel in SOURCES:
        d = 'third_party/mbedtls/' + os.path.dirname(rel)
        if d not in dirs:
            dirs.append(d)
    objs = [os.path.splitext(os.path.basename(r))[0] + '.o' for r in SOURCES]
    if len(set(objs)) != len(objs):
        sys.exit('two sources share an object name')
    with open(MK, 'w') as f:
        f.write('# Generated by mbedtls_port/vendor_mbedtls.py - do not edit.\n')
        f.write('# Mbed TLS %s, TF-PSA-Crypto %s\n\n' % (mb, psa))
        f.write('MBEDTLS_SRCDIRS = \\\n')
        f.write(' \\\n'.join('\t' + d for d in dirs) + '\n\n')
        f.write('MBEDTLS_OBJS = \\\n')
        f.write(' \\\n'.join('\t$(OBJDIR)/' + o for o in objs) + '\n')
    print('vendored %d files from %s (%s, %s) into %s' % (n, src_root, mb, psa, DEST))
    print('wrote %s' % MK)


if __name__ == '__main__':
    main()
