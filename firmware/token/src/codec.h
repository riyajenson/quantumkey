#ifndef QK_CODEC_H
#define QK_CODEC_H
#include <stddef.h>
#include <stdint.h>

/* base64url without padding. encode writes NUL-terminated text; returns length. */
size_t qk_b64e(const uint8_t *in, size_t len, char *out);
/* Strict, canonical decode (as quantumkey.crypto.b64d). Returns the decoded
 * length, or -1 for any non-canonical or malformed input or if it exceeds cap. */
long qk_b64d(const char *in, size_t len, uint8_t *out, size_t cap);
/* Exactly 2*n hex digits (either case) to n bytes. Returns 0 on success. */
int qk_hex_decode(const char *in, size_t len, uint8_t *out, size_t n);
void qk_hex_encode(const uint8_t *in, size_t n, char *out); /* lowercase, NUL-terminated */

/* Appends to a bounded output buffer; any overflow is sticky. */
typedef struct { char *buf; size_t len, cap; int overflow; } qk_out;
void qk_put(qk_out *o, const char *s, size_t n);
void qk_puts(qk_out *o, const char *s);
/* A JSON string with Python json.dumps (ensure_ascii) escaping: \" \ \b \f \n \r \t,
 * other bytes outside 0x20..0x7e as \u00xx. Input is ASCII (the parser refuses others). */
void qk_put_json_string(qk_out *o, const char *s, size_t n);
void qk_put_int(qk_out *o, long long v);
#endif
