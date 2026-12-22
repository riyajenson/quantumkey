#include "json.h"

#include <string.h>

typedef struct { const char *s; size_t len, pos; qj_doc *doc; } parser;

static void ws(parser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
        p->pos++;
    }
}

static int new_node(parser *p, qj_type t) {
    if (p->doc->count >= QJ_MAX_NODES) return -1;
    int i = p->doc->count++;
    qj_node *n = &p->doc->nodes[i];
    memset(n, 0, sizeof *n);
    n->type = t; n->child = n->next = -1;
    return i;
}

static int put_utf8(parser *p, unsigned long cp) {
    qj_doc *d = p->doc;
    unsigned char b[4]; int n;
    if (cp < 0x80) { b[0] = (unsigned char)cp; n = 1; }
    else if (cp < 0x800) { b[0] = 0xC0 | cp >> 6; b[1] = 0x80 | (cp & 63); n = 2; }
    else if (cp < 0x10000) { b[0] = 0xE0 | cp >> 12; b[1] = 0x80 | (cp >> 6 & 63); b[2] = 0x80 | (cp & 63); n = 3; }
    else { b[0] = 0xF0 | cp >> 18; b[1] = 0x80 | (cp >> 12 & 63); b[2] = 0x80 | (cp >> 6 & 63); b[3] = 0x80 | (cp & 63); n = 4; }
    if (d->arena_len + (size_t)n > d->arena_cap) return -1;
    memcpy(d->arena + d->arena_len, b, (size_t)n);
    d->arena_len += (size_t)n;
    return 0;
}

static int hex4(parser *p, unsigned long *out) {
    if (p->pos + 4 > p->len) return -1;
    unsigned long v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p->s[p->pos++];
        int h = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
              : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (h < 0) return -1;
        v = v << 4 | (unsigned long)h;
    }
    *out = v;
    return 0;
}

/* Decode a string at p->pos (on the opening quote) into the arena. */
static int string(parser *p, const char **out, size_t *out_len) {
    qj_doc *d = p->doc;
    p->pos++; /* opening quote */
    size_t start = d->arena_len;
    while (1) {
        if (p->pos >= p->len) return -1;
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') break;
        if (c < 0x20) return -1; /* raw control characters are not allowed */
        if (c != '\\') { /* a raw byte (UTF-8 passes through unchanged) */
            if (d->arena_len + 1 > d->arena_cap) return -1;
            d->arena[d->arena_len++] = (char)c;
            continue;
        }
        if (p->pos >= p->len) return -1;
        char e = p->s[p->pos++];
        unsigned long cp;
        switch (e) {
        case '"': cp = '"'; break;
        case '\\': cp = '\\'; break;
        case '/': cp = '/'; break;
        case 'b': cp = '\b'; break;
        case 'f': cp = '\f'; break;
        case 'n': cp = '\n'; break;
        case 'r': cp = '\r'; break;
        case 't': cp = '\t'; break;
        case 'u':
            if (hex4(p, &cp)) return -1;
            if (cp >= 0xD800 && cp < 0xDC00 && p->pos + 6 <= p->len && p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                unsigned long low; p->pos += 2;
                if (hex4(p, &low)) return -1;
                if (low >= 0xDC00 && low < 0xE000) cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                else { if (put_utf8(p, cp)) return -1; cp = low; }
            }
            break;
        default: return -1;
        }
        if (put_utf8(p, cp)) return -1;
    }
    *out = d->arena + start;
    *out_len = d->arena_len - start;
    return 0;
}

static int value(parser *p, int depth);

static int number(parser *p) {
    size_t start = p->pos;
    int is_float = 0;
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) return -1;
    if (p->s[p->pos] == '0') p->pos++;
    else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') { while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++; }
    else return -1;
    if (p->pos < p->len && p->s[p->pos] == '.') {
        is_float = 1; p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return -1;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        is_float = 1; p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return -1;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    int n = new_node(p, is_float ? QJ_FLOAT : QJ_INT);
    if (n < 0) return -1;
    if (!is_float) {
        /* Integers outside int64 become QJ_FLOAT: valid JSON, but no field accepts them. */
        long long v = 0; int neg = p->s[start] == '-';
        for (size_t i = start + neg; i < p->pos; i++) {
            int digit = p->s[i] - '0';
            if (v > (9223372036854775807LL - digit) / 10) { p->doc->nodes[n].type = QJ_FLOAT; return n; }
            v = v * 10 + digit;
        }
        p->doc->nodes[n].num = neg ? -v : v;
    }
    return n;
}

static int literal(parser *p, const char *word, qj_type t, int b) {
    size_t n = strlen(word);
    if (p->pos + n > p->len || memcmp(p->s + p->pos, word, n)) return -1;
    p->pos += n;
    int i = new_node(p, t);
    if (i >= 0) p->doc->nodes[i].boolean = b;
    return i;
}

static int container(parser *p, int depth, int object) {
    int self = new_node(p, object ? QJ_OBJ : QJ_ARR), last = -1;
    if (self < 0) return -1;
    p->pos++; ws(p);
    if (p->pos < p->len && p->s[p->pos] == (object ? '}' : ']')) { p->pos++; return self; }
    while (1) {
        const char *key = NULL; size_t key_len = 0;
        if (object) {
            ws(p);
            if (p->pos >= p->len || p->s[p->pos] != '"' || string(p, &key, &key_len)) return -1;
            ws(p);
            if (p->pos >= p->len || p->s[p->pos++] != ':') return -1;
        }
        int child = value(p, depth + 1);
        if (child < 0) return -1;
        p->doc->nodes[child].key = key; p->doc->nodes[child].key_len = key_len;
        if (last < 0) p->doc->nodes[self].child = child; else p->doc->nodes[last].next = child;
        last = child;
        ws(p);
        if (p->pos >= p->len) return -1;
        char c = p->s[p->pos++];
        if (c == ',') continue;
        if (c == (object ? '}' : ']')) return self;
        return -1;
    }
}

static int value(parser *p, int depth) {
    if (depth > QJ_MAX_DEPTH) return -1;
    ws(p);
    if (p->pos >= p->len) return -1;
    char c = p->s[p->pos];
    if (c == '{') return container(p, depth, 1);
    if (c == '[') return container(p, depth, 0);
    if (c == '"') {
        int n = new_node(p, QJ_STR);
        if (n < 0 || string(p, &p->doc->nodes[n].str, &p->doc->nodes[n].str_len)) return -1;
        return n;
    }
    if (c == 't') return literal(p, "true", QJ_BOOL, 1);
    if (c == 'f') return literal(p, "false", QJ_BOOL, 0);
    if (c == 'n') return literal(p, "null", QJ_NULL, 0);
    return number(p);
}

int qj_parse(qj_doc *doc, const char *text, size_t len) {
    parser p = {text, len, 0, doc};
    doc->count = 0; doc->arena_len = 0;
    int root = value(&p, 0);
    if (root < 0) return -1;
    ws(&p);
    return p.pos == len ? root : -1;
}

int qj_get(const qj_doc *doc, int obj, const char *key) {
    size_t n = strlen(key);
    int found = -1;
    for (int c = doc->nodes[obj].child; c >= 0; c = doc->nodes[c].next)
        if (doc->nodes[c].key_len == n && !memcmp(doc->nodes[c].key, key, n)) found = c;
    return found;
}
