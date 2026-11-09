#ifndef WSECRET_SECRET_API_H
#define WSECRET_SECRET_API_H

#include <stddef.h>
#include <stdint.h>

#define WSECRET_HEADER_USED 41U
#define WSECRET_BLOCK_SIZE 512U
#define WSECRET_ENTRY_PLAINTEXT (WSECRET_BLOCK_SIZE - hydro_secretbox_HEADERBYTES)
#define WSECRET_KEY_SIZE hydro_secretbox_KEYBYTES

int wsecret_header(const void *header);
int wsecret_unlock(const void *header, void *pass, size_t len, uint8_t *out);
int wsecret_decrypt(const uint8_t *key, const void *block, uint8_t *out);
int wsecret_totp(const uint8_t *value, size_t len, uint64_t counter, uint8_t *out);
int wsecret_totp32(const uint8_t *value, size_t len, uint64_t counter, uint8_t *out);

#endif
