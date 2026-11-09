/*
 * Native adapter for angt/secret's NOMAIN API.
 *
 * Upstream keeps the header, derived key and decrypted entry in one static
 * state object. Rust callers own independent StoreKey values, so every stateful
 * entry point below copies the result out and wipes the global state with
 * s_lock(). hydrogen-sys serialises all calls that touch this state.
 */
#define NOMAIN
#include "upstream-secret.c"
#include "secret_api.h"

int
wsecret_header(const void *header)
{
    int ret = s_header(header);
    s_lock();
    return ret;
}

int
wsecret_unlock(const void *header, void *pass, size_t len, uint8_t *out)
{
    int ret;

    // Header::parse calls s_header() at the format boundary. Derivation itself
    // stays usable for synthetic KDF headers, as the existing StoreKey API
    // requires; s_unlock() only reads the master and opslimit.
    memcpy(&s.x.hdr, header, sizeof(s.x.hdr));
    ret = s_unlock(pass, len);
    if (!ret)
        memcpy(out, s.x.key.b, sizeof(s.x.key.b));
    s_lock();
    return ret;
}

int
wsecret_decrypt(const uint8_t *key, const void *block, uint8_t *out)
{
    const void *entry;
    int ret;

    memcpy(s.x.key.b, key, sizeof(s.x.key.b));
    entry = s_decrypt(block);
    ret = entry ? 0 : 1;
    if (entry)
        memcpy(out, entry, sizeof(s.entry));
    else
        hydro_memzero(out, sizeof(s.entry));
    s_lock();
    return ret;
}

static int
wsecret_totp_impl(const uint8_t *value, size_t len, uint64_t counter,
                  uint8_t *out, int base32)
{
    struct s_secret secret = {0};
    struct s_totp code;
    int ret;

    secret.value = value;
    secret.len = len;
    code = base32 ? s_totp32(secret, counter) : s_totp(secret, counter);
    ret = code.b[0] ? 0 : 1;
    if (!ret)
        memcpy(out, code.b, 6);
    else
        hydro_memzero(out, 6);
    hydro_memzero(&code, sizeof(code));
    return ret;
}

int
wsecret_totp(const uint8_t *value, size_t len, uint64_t counter, uint8_t *out)
{
    return wsecret_totp_impl(value, len, counter, out, 0);
}

int
wsecret_totp32(const uint8_t *value, size_t len, uint64_t counter, uint8_t *out)
{
    return wsecret_totp_impl(value, len, counter, out, 1);
}
