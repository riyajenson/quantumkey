/* Hardware abstraction for the QuantumKey token firmware (Phase 8).
 *
 * The token core (src/) is portable C99 and calls only these functions. A board
 * port implements them for its MCU; hal/host_liboqs.c implements them on a
 * desktop for simulation (stdio framing, liboqs ML-DSA, the host clock).
 */
#ifndef QK_HAL_H
#define QK_HAL_H

#include <stddef.h>
#include <stdint.h>

/* Transport: read exactly `len` bytes. Returns 0 on success, 1 on end of input
 * before the first byte, -1 on a short read or error. */
int qk_hal_read(uint8_t *buf, size_t len);
/* Write all `len` bytes and flush. Returns 0 on success. */
int qk_hal_write(const uint8_t *buf, size_t len);

/* Cryptographic random bytes (a board needs a conditioned, health-tested TRNG). */
void qk_hal_random(uint8_t *buf, size_t len);
/* Unix seconds from a trusted clock, or -1 if the device has none. */
int64_t qk_hal_unix_time(void);
/* Milliseconds from a monotonic clock (for the per-minute signing limit). */
uint64_t qk_hal_monotonic_ms(void);

/* SHA-256 of one buffer. */
void qk_hal_sha256(uint8_t out[32], const uint8_t *in, size_t len);

/* ML-DSA (FIPS 204, pure, empty context). `alg` is "ML-DSA-44", "-65" or "-87".
 * Each returns 0 on success. */
int qk_mldsa_keypair(const char *alg, uint8_t *public_key, uint8_t *secret_key);
int qk_mldsa_sign(const char *alg, uint8_t *signature, size_t *signature_len,
                  const uint8_t *message, size_t message_len, const uint8_t *secret_key);

#endif
