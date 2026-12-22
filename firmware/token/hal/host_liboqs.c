/* Host HAL for simulating the token on a desktop (Phase 8): frames over
 * stdin/stdout, /dev/urandom, the host clock, and OpenSSL for SHA-256 and liboqs for
 * ML-DSA. A board port replaces this file; nothing in src/ changes. */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <oqs/oqs.h>
#include <openssl/sha.h>

#include "qk_hal.h"

int qk_hal_read(uint8_t *buf, size_t len) {
    size_t got = fread(buf, 1, len, stdin);
    if (got == len) return 0;
    return got == 0 ? 1 : -1;
}

int qk_hal_write(const uint8_t *buf, size_t len) {
    if (fwrite(buf, 1, len, stdout) != len) return -1;
    return fflush(stdout) ? -1 : 0;
}

void qk_hal_random(uint8_t *buf, size_t len) { OQS_randombytes(buf, len); }

int64_t qk_hal_unix_time(void) { return (int64_t)time(NULL); }

uint64_t qk_hal_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

void qk_hal_sha256(uint8_t out[32], const uint8_t *in, size_t len) { SHA256(in, len, out); }

int qk_mldsa_keypair(const char *alg, uint8_t *public_key, uint8_t *secret_key) {
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (!sig) return -1;
    int rc = OQS_SIG_keypair(sig, public_key, secret_key) == OQS_SUCCESS ? 0 : -1;
    OQS_SIG_free(sig);
    return rc;
}

int qk_mldsa_sign(const char *alg, uint8_t *signature, size_t *signature_len,
                  const uint8_t *message, size_t message_len, const uint8_t *secret_key) {
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (!sig) return -1;
    int rc = OQS_SIG_sign(sig, signature, signature_len, message, message_len, secret_key) == OQS_SUCCESS ? 0 : -1;
    OQS_SIG_free(sig);
    return rc;
}
