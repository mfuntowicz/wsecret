/*
 * angt/secret shared primitives, upstream commit
 * bc582b032b4c3b9420968936f251ba4d89bd3403 (v0.21).
 *
 * This is secret.c through s_totp32(); the POSIX CLI below that point is not
 * part of the NOMAIN API. The only source change is the native S_EXPORT branch:
 * upstream's export_name attribute is wasm-specific.
 */
#define _GNU_SOURCE
#include "libhydrogen/hydrogen.c"

#include <stdint.h>
#include <string.h>

#ifdef NOMAIN
#ifdef __wasm__
#define S_EXPORT(name) __attribute__((export_name(name)))
#else
#define S_EXPORT(name)
#endif
#else
#define S_EXPORT(name) static
#endif

#ifndef NOMAIN
#include "argz/argz.c"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#ifdef __FreeBSD__
#include <sys/procctl.h>
#endif

#ifdef __APPLE__
#define PT_DENY_ATTACH 31
extern int ptrace(int, pid_t, char *, int);
#endif
#endif

#define S_COUNT(x)  (sizeof(x) / sizeof((x)[0]))
#define S_VER_MAJOR  0U
#define S_VER_MINOR  21U
#define S_ENTRYSIZE  512U
#define S_PWDGENLEN  25U
#define S_KEYLENMAX  255U
#define S_OPS_LIMIT  10000U
#define S_ENV_AGENT "SECRET_AGENT"
#define S_ENV_STORE "SECRET_STORE"

struct s_key {
    uint8_t b[hydro_secretbox_KEYBYTES];
};

struct s_secret {
    const char *name;
    const uint8_t *value;
    size_t len;
};

struct s_totp {
    char b[7];
};

_Static_assert(hydro_pwhash_MASTERKEYBYTES == hydro_secretbox_KEYBYTES, "");

static struct {
    char path[1024];
    struct {
        struct {
            uint8_t version;
            struct s_key master;
            uint8_t ops_limit[8];
        } hdr;
        struct s_key key;
    } x;
    struct {
        uint8_t slen[2];
        uint8_t data[S_ENTRYSIZE - hydro_secretbox_HEADERBYTES - 2U];
    } entry;
    uint8_t enc[S_ENTRYSIZE];
    char ctx_master[hydro_pwhash_CONTEXTBYTES];
    char ctx_secret[hydro_secretbox_CONTEXTBYTES];
    char ctx_passwd[hydro_pwhash_CONTEXTBYTES];
    int pass_ok;
} s = {
    .ctx_master = "MASTER",
    .ctx_secret = "SECRET",
    .ctx_passwd = "PASSWD",
};

static int
s_derive(struct s_key *out, void *pass, size_t len, const char *ctx,
         const struct s_key *key)
{
    return hydro_pwhash_deterministic(out->b, sizeof(out->b),
                                      pass, len, ctx, key->b,
                                      load64_le(s.x.hdr.ops_limit), 0, 1);
}

S_EXPORT("secret_header") int
s_header(const void *buf)
{
    memcpy(&s.x.hdr, buf, sizeof(s.x.hdr));

    if (s.x.hdr.version != S_VER_MAJOR)
        return 1;

    if (load64_le(s.x.hdr.ops_limit) < S_OPS_LIMIT)
        return 2;

    return 0;
}

S_EXPORT("secret_unlock") int
s_unlock(void *pass, size_t len)
{
    int ret = s_derive(&s.x.key, pass, len, s.ctx_master, &s.x.hdr.master);
    hydro_memzero(pass, len);
    return ret;
}

S_EXPORT("secret_lock") void
s_lock(void)
{
    hydro_memzero(&s.x.key, sizeof(s.x.key));
    hydro_memzero(&s.entry, sizeof(s.entry));
    hydro_memzero(s.enc, sizeof(s.enc));
    s.pass_ok = 0;
}

S_EXPORT("secret_decrypt") const void *
s_decrypt(const void *buf)
{
    return hydro_secretbox_decrypt(&s.entry, buf, S_ENTRYSIZE, 0,
                                   s.ctx_secret, s.x.key.b) ? NULL : &s.entry;
}

#ifndef NOMAIN
_Noreturn static void
s_exit(int code)
{
    s_lock();
    exit(code);
}

_Noreturn static void
s_fatal(const char *fmt, ...)
{
    va_list ap;
    char tmp[256] = "Fatal: ";
    char *buf = &tmp[7];
    size_t size = sizeof(tmp) - 7;

    va_start(ap, fmt);
    int ret = vsnprintf(buf, size, fmt, ap);
    va_end(ap);

    if (ret <= 0)
        s_exit(1);

    if (size <= (size_t)ret)
        ret = size - 1;

    buf[ret] = '\n';
    (void)!write(2, tmp, ret + 8);
    s_exit(1);
}

static size_t
s_keylen(const char *str)
{
    if (!str || !str[0])
        s_fatal("Empty keys are not allowed");

    for (size_t i = 0; i <= S_KEYLENMAX; i++) {
        if (!str[i])
            return i;
        if (str[i] > 0 && str[i] <= ' ')
            s_fatal("Special characaters are not allowed in keys");
    }
    s_fatal("Keys are limited to %u bytes", S_KEYLENMAX);
}
#endif

static void
s_sha1_process(const uint8_t *buf, uint32_t x[5])
{
    uint32_t w[80];
    uint32_t a = x[0], b = x[1], c = x[2], d = x[3], e = x[4];

    for (int i = 0; i < 16; i++)
        w[i] = load32_be(&buf[i << 2]);

    for (int i = 16; i < 80; i++)
        w[i] = ROTL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    for (int i = 0; i < 80; i++) {
        uint32_t t = ROTL32(a, 5) + e + w[i];
             if (i < 20) t += 0x5A827999 + ((b & c) | ((~b) & d));
        else if (i < 40) t += 0x6ED9EBA1 + (b ^ c ^ d);
        else if (i < 60) t += 0x8F1BBCDC + ((b & c) | (b & d) | (c & d));
        else             t += 0xCA62C1D6 + (b ^ c ^ d);
        e = d; d = c; c = ROTL32(b, 30); b = a; a = t;
    }
    x[0] += a; x[1] += b; x[2] += c; x[3] += d; x[4] += e;

    hydro_memzero(w, sizeof(w));
}

static void
s_sha1(uint8_t *digest, const uint8_t *buf, size_t len)
{
    uint8_t tmp[64] = {0};
    uint32_t x[] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};

    s_sha1_process(buf, x);
    memcpy(tmp, buf + 64, len - 64);
    tmp[len - 64] = 0x80;
    store64_be(tmp + 56, len << 3);
    s_sha1_process(tmp, x);

    for (int i = 0; i < 5; i++)
        store32_be(&digest[i << 2], x[i]);

    hydro_memzero(tmp, sizeof(tmp));
    hydro_memzero(x, sizeof(x));
}

S_EXPORT("secret_totp") struct s_totp
s_totp(struct s_secret secret, uint64_t counter)
{
    struct s_totp out = {0};

    if (!secret.len || secret.len > 64)
        return out;

    uint8_t h[20];
    uint8_t ki[64 +  8] = {0};
    uint8_t ko[64 + 20] = {0};

    memcpy(ki, secret.value, secret.len);
    memcpy(ko, secret.value, secret.len);

    for (int i = 0; i < 64; i++) {
        ki[i] ^= 0x36;
        ko[i] ^= 0x5c;
    }
    store64_be(&ki[64], counter);
    s_sha1(&ko[64], ki, sizeof(ki));
    s_sha1(h, ko, sizeof(ko));

    hydro_memzero(ki, sizeof(ki));
    hydro_memzero(ko, sizeof(ko));

    uint32_t ret = (load32_be(&h[h[19] & 0xF]) & ~(UINT32_C(1) << 31))
                 % UINT32_C(1000000);

    hydro_memzero(h, sizeof(h));

    for (size_t i = sizeof(out.b) - 1; i--; ret /= 10)
        out.b[i] = '0' + ret % 10;

    return out;
}

static int
s_b32(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    } else if (c >= '2' && c <= '7') {
        return c - '2' + ('Z' - 'A') + 1;
    }
    return -1;
}

S_EXPORT("secret_totp32") struct s_totp
s_totp32(struct s_secret secret, uint64_t counter)
{
    struct s_totp ret = {0};
    uint8_t out[64];
    size_t outlen = 0;
    unsigned buf = 0;
    int bits = 0;

    for (int i = 0; i < secret.len; i++) {
        uint8_t c = secret.value[i];

        if (!c || c == '=' || c == '\n')
            break;

        int v = s_b32(c);

        if (v < 0)
            goto done;

        buf = (buf << 5) | (unsigned)v;
        bits += 5;

        if (bits < 8)
            continue;

        if (outlen == sizeof(out) - 1)
            goto done;

        bits -= 8;
        out[outlen++] = (buf >> bits) & 0xFF;
    }
    if (bits)
        out[outlen++] = (buf << (8 - bits)) & 0xFF;

    struct s_secret decoded = {
        .name = secret.name,
        .value = out,
        .len = outlen,
    };
    ret = s_totp(decoded, counter);

done:
    hydro_memzero(out, sizeof(out));
    return ret;
}
