#include "codec.h"

#include <stdio.h>
#include <string.h>

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t qk_b64e(const uint8_t *in, size_t len, char *out) {
    size_t o = 0, i = 0;
    for (; i + 2 < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        out[o++] = B64[v >> 18 & 63]; out[o++] = B64[v >> 12 & 63];
        out[o++] = B64[v >> 6 & 63];  out[o++] = B64[v & 63];
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64[v >> 18 & 63]; out[o++] = B64[v >> 12 & 63];
    } else if (len - i == 2) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
        out[o++] = B64[v >> 18 & 63]; out[o++] = B64[v >> 12 & 63]; out[o++] = B64[v >> 6 & 63];
    }
    out[o] = '\0';
    return o;
}

static int b64v(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

long qk_b64d(const char *in, size_t len, uint8_t *out, size_t cap) {
    if (len % 4 == 1) return -1;
    size_t full = len / 4 * 4, o = 0;
    size_t need = len / 4 * 3 + (len % 4 == 2 ? 1 : len % 4 == 3 ? 2 : 0);
    if (need > cap) return -1;
    for (size_t i = 0; i < full; i += 4) {
        int a = b64v(in[i]), b = b64v(in[i + 1]), c = b64v(in[i + 2]), d = b64v(in[i + 3]);
        if ((a | b | c | d) < 0) return -1;
        uint32_t v = (uint32_t)a << 18 | (uint32_t)b << 12 | (uint32_t)c << 6 | (uint32_t)d;
        out[o++] = v >> 16; out[o++] = v >> 8 & 255; out[o++] = v & 255;
    }
    size_t rest = len - full;
    if (rest == 2) {
        int a = b64v(in[full]), b = b64v(in[full + 1]);
        if ((a | b) < 0 || (b & 15)) return -1; /* unused bits must be zero: canonical */
        out[o++] = (uint8_t)(a << 2 | b >> 4);
    } else if (rest == 3) {
        int a = b64v(in[full]), b = b64v(in[full + 1]), c = b64v(in[full + 2]);
        if ((a | b | c) < 0 || (c & 3)) return -1;
        out[o++] = (uint8_t)(a << 2 | b >> 4);
        out[o++] = (uint8_t)((b & 15) << 4 | c >> 2);
    }
    return (long)o;
}

static int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int qk_hex_decode(const char *in, size_t len, uint8_t *out, size_t n) {
    if (len != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int h = hexv(in[2 * i]), l = hexv(in[2 * i + 1]);
        if (h < 0 || l < 0) return -1;
        out[i] = (uint8_t)(h << 4 | l);
    }
    return 0;
}

void qk_hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = H[in[i] >> 4]; out[2 * i + 1] = H[in[i] & 15]; }
    out[2 * n] = '\0';
}

void qk_put(qk_out *o, const char *s, size_t n) {
    if (o->overflow || o->len + n >= o->cap) { o->overflow = 1; return; }
    memcpy(o->buf + o->len, s, n);
    o->len += n;
    o->buf[o->len] = '\0';
}

void qk_puts(qk_out *o, const char *s) { qk_put(o, s, strlen(s)); }

void qk_put_json_string(qk_out *o, const char *s, size_t n) {
    qk_put(o, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char esc[8];
        switch (c) {
        case '"': qk_put(o, "\\\"", 2); break;
        case '\\': qk_put(o, "\\\\", 2); break;
        case '\b': qk_put(o, "\\b", 2); break;
        case '\f': qk_put(o, "\\f", 2); break;
        case '\n': qk_put(o, "\\n", 2); break;
        case '\r': qk_put(o, "\\r", 2); break;
        case '\t': qk_put(o, "\\t", 2); break;
        default:
            if (c < 0x20 || c > 0x7e) {
                snprintf(esc, sizeof esc, "\\u%04x", c);
                qk_put(o, esc, 6);
            } else {
                qk_put(o, (const char *)&s[i], 1);
            }
        }
    }
    qk_put(o, "\"", 1);
}

void qk_put_int(qk_out *o, long long v) {
    char tmp[24];
    int n = snprintf(tmp, sizeof tmp, "%lld", v);
    qk_put(o, tmp, (size_t)n);
}
