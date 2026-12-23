/* Token core and command dispatch: the C counterpart of SigningCore
 * (quantumkey/authenticator/core.py) and handle()/serve() in token.py.
 * Same commands (info, create, public, sign), same checks in the same order,
 * same error strings. There is no command that exports a key or signs
 * caller-supplied bytes. Stricter than the Python token in three ways, each
 * refused as "malformed request": text fields must be ASCII and at most
 * QK_MAX_TEXT bytes, binaries are bounded by the largest ML-DSA sizes, and a
 * policy may not ask for more than QK_MAX_RATE signatures per minute. */
#include <stdio.h>
#include <string.h>

#include "codec.h"
#include "json.h"
#include "proto.h"
#include "qk_hal.h"
#include "qk_token.h"

typedef struct { const char *name; size_t pk, sk, sig; } alg_info;
static const alg_info ALGS[] = {
    {"ML-DSA-44", 1312, 2560, 2420}, {"ML-DSA-65", 1952, 4032, 3309}, {"ML-DSA-87", 2592, 4896, 4627},
};

typedef struct {
    int used;
    char id[QK_MAX_TEXT + 1]; size_t id_len;
    const alg_info *alg;
    uint8_t pk[QK_PK_MAX], sk[QK_SK_MAX];
    qk_policy policy;
    uint64_t sign_ms[QK_MAX_RATE]; size_t n_signs;
} slot;

static slot slots[QK_MAX_CREDENTIALS];
static char device_id[4 + 32 + 1];

void qk_init(void) {
    uint8_t r[16];
    memset(slots, 0, sizeof slots);
    qk_hal_random(r, sizeof r);
    memcpy(device_id, "qkd-", 4);
    qk_hex_encode(r, sizeof r, device_id + 4);
}

/* -- replies ------------------------------------------------------------------------ */

static void reply_error(qk_out *o, const char *error) {
    o->len = 0; o->overflow = 0;
    qk_puts(o, "{\"ok\":false,\"error\":");
    qk_put_json_string(o, error, strlen(error));
    qk_puts(o, "}");
}

static char refusal[QK_MAX_TEXT + 64];
static const char *refuse(const char *a, const char *b) { /* "a" + "b" into a static buffer */
    size_t n = strlen(a), m = b ? strlen(b) : 0;
    if (n + m >= sizeof refusal) m = sizeof refusal - 1 - n;
    memcpy(refusal, a, n); if (m) memcpy(refusal + n, b, m); refusal[n + m] = '\0';
    return refusal;
}

/* -- field access (KeyError / TypeError in Python both mean "malformed request") ----- */

#define MALFORMED "malformed request"

static int text(const qj_doc *d, int obj, const char *key, const char **s, size_t *n) {
    int i = qj_get(d, obj, key);
    if (i < 0 || d->nodes[i].type != QJ_STR || d->nodes[i].str_len > QK_MAX_TEXT) return -1;
    for (size_t k = 0; k < d->nodes[i].str_len; k++)
        if ((unsigned char)d->nodes[i].str[k] >= 0x80) return -1;
    *s = d->nodes[i].str; *n = d->nodes[i].str_len;
    return 0;
}

/* An optional text field: missing or null gives *present = 0. */
static int optional_text(const qj_doc *d, int obj, const char *key, int *present, const char **s, size_t *n) {
    int i = qj_get(d, obj, key);
    *present = !(i < 0 || d->nodes[i].type == QJ_NULL);
    return *present ? text(d, obj, key, s, n) : 0;
}

static long binary(const qj_doc *d, int obj, const char *key, uint8_t *out, size_t cap) {
    int i = qj_get(d, obj, key);
    if (i < 0 || d->nodes[i].type != QJ_STR) return -1;
    return qk_b64d(d->nodes[i].str, d->nodes[i].str_len, out, cap);
}

static slot *find(const char *id, size_t n) {
    for (int i = 0; i < QK_MAX_CREDENTIALS; i++)
        if (slots[i].used && slots[i].id_len == n && !memcmp(slots[i].id, id, n)) return &slots[i];
    return NULL;
}

static void public_reply(qk_out *o, const slot *s) {
    static char b64[QK_POLICY_MAX * 2 + QK_PK_MAX * 2];
    qk_puts(o, "{\"ok\":true,\"credential_id\":"); qk_put_json_string(o, s->id, s->id_len);
    qk_puts(o, ",\"algorithm\":"); qk_put_json_string(o, s->alg->name, strlen(s->alg->name));
    qk_puts(o, ",\"public_key\":\""); qk_put(o, b64, qk_b64e(s->pk, s->alg->pk, b64));
    qk_puts(o, "\",\"policy\":\""); qk_put(o, b64, qk_b64e(s->policy.canonical, s->policy.canonical_len, b64));
    qk_puts(o, "\"}");
}

/* -- commands -------------------------------------------------------------------------- */

static void cmd_create(const qj_doc *d, int root, qk_out *o) {
    static uint8_t policy_bytes[QK_POLICY_MAX];
    static qk_policy policy;
    const char *alg, *id; size_t alg_n, id_n;
    long pn = binary(d, root, "policy", policy_bytes, sizeof policy_bytes);
    if (pn < 0 || qk_policy_parse(&policy, policy_bytes, (size_t)pn)
        || text(d, root, "algorithm", &alg, &alg_n) || text(d, root, "credential_id", &id, &id_n)) {
        reply_error(o, MALFORMED); return;
    }
    if (find(id, id_n)) { reply_error(o, "credential already exists"); return; }
    const alg_info *info = NULL;
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++)
        if (strlen(ALGS[i].name) == alg_n && !memcmp(ALGS[i].name, alg, alg_n)) info = &ALGS[i];
    if (!info) {
        char name[QK_MAX_TEXT + 1]; memcpy(name, alg, alg_n); name[alg_n] = '\0';
        reply_error(o, refuse("unsupported algorithm: ", name)); return;
    }
    if (policy.max_signs > QK_MAX_RATE) { reply_error(o, MALFORMED); return; }
    slot *s = NULL;
    for (int i = 0; i < QK_MAX_CREDENTIALS && !s; i++) if (!slots[i].used) s = &slots[i];
    if (!s) { reply_error(o, "token is full"); return; }
    memset(s, 0, sizeof *s);
    if (qk_mldsa_keypair(info->name, s->pk, s->sk)) { reply_error(o, "key generation failed"); return; }
    s->used = 1; s->alg = info;
    memcpy(s->id, id, id_n); s->id_len = id_n;
    s->policy = policy;
    public_reply(o, s);
}

static void cmd_sign(const qj_doc *d, int root, qk_out *o) {
    static uint8_t challenge[64], target_pk[QK_PK_MAX], target_ph[64], head[32];
    static uint8_t message[4096], signature[QK_SIG_MAX];
    const char *rp, *tx, *cid, *t_id = NULL, *t_alg = NULL, *revoke = NULL, *veto = NULL, *head_hex = NULL;
    size_t rp_n, tx_n, cid_n, t_id_n = 0, t_alg_n = 0, revoke_n = 0, veto_n = 0, head_n = 0;
    long challenge_n, t_pk_n = 0, t_ph_n = 0;
    int has_target = 0, has_revoke, has_veto, has_head;

    int t = qj_get(d, root, "target");
    if (t >= 0 && d->nodes[t].type != QJ_NULL) {
        int count = 0;
        if (d->nodes[t].type != QJ_OBJ) { reply_error(o, MALFORMED); return; }
        for (int c = d->nodes[t].child; c >= 0; c = d->nodes[c].next) count++;
        if (count != 4 || qj_get(d, t, "credential_id") < 0 || qj_get(d, t, "algorithm") < 0
            || qj_get(d, t, "public_key") < 0 || qj_get(d, t, "policy_hash") < 0) { reply_error(o, MALFORMED); return; }
        has_target = 1;
    }
    int op = qj_get(d, root, "operation");
    if (op < 0 || d->nodes[op].type != QJ_INT || d->nodes[op].num < QK_REGISTER || d->nodes[op].num > QK_VETO) {
        reply_error(o, MALFORMED); return;
    }
    int operation = (int)d->nodes[op].num;
    if (text(d, root, "rp_id", &rp, &rp_n) || text(d, root, "transaction_id", &tx, &tx_n)
        || (challenge_n = binary(d, root, "challenge", challenge, sizeof challenge)) < 0) { reply_error(o, MALFORMED); return; }
    if (has_target && (text(d, t, "credential_id", &t_id, &t_id_n) || text(d, t, "algorithm", &t_alg, &t_alg_n)
        || (t_pk_n = binary(d, t, "public_key", target_pk, sizeof target_pk)) < 0
        || (t_ph_n = binary(d, t, "policy_hash", target_ph, sizeof target_ph)) < 0)) { reply_error(o, MALFORMED); return; }
    if (optional_text(d, root, "revoke_target", &has_revoke, &revoke, &revoke_n)
        || optional_text(d, root, "veto_change", &has_veto, &veto, &veto_n)
        || optional_text(d, root, "history_head", &has_head, &head_hex, &head_n)
        || text(d, root, "credential_id", &cid, &cid_n)) { reply_error(o, MALFORMED); return; }

    /* SigningCore.sign: the credential, then _validate, then the policy. */
    slot *s = find(cid, cid_n);
    if (!s) { reply_error(o, "unknown credential"); return; }
    int account_change = operation >= QK_MIGRATE;
    if (challenge_n != 32) { reply_error(o, "challenge must be 32 bytes"); return; }
    if (!tx_n || !rp_n) { reply_error(o, "transaction and relying party are required"); return; }
    if ((operation == QK_MIGRATE || operation == QK_ENROLL) != has_target) {
        reply_error(o, "a new-credential target is required for, and only for, migrate and enroll"); return;
    }
    if ((operation == QK_REVOKE) != has_revoke) { reply_error(o, "a revoke target is required for, and only for, revoke"); return; }
    if (has_revoke && !revoke_n) { reply_error(o, "revoke target must not be empty"); return; }
    if ((operation == QK_VETO) != has_veto) { reply_error(o, "a pending change is required for, and only for, veto"); return; }
    if (has_veto && !veto_n) { reply_error(o, "pending change must not be empty"); return; }
    if (account_change != has_head) { reply_error(o, "a log head is required for, and only for, account changes"); return; }
    if (has_head && qk_hex_decode(head_hex, head_n, head, 32)) { reply_error(o, "log head must be 32 bytes of hex"); return; }

    const qk_policy *p = &s->policy;
    uint64_t now_ms = qk_hal_monotonic_ms();
    size_t recent = 0;
    for (size_t i = 0; i < s->n_signs; i++) if (now_ms - s->sign_ms[i] < 60000) s->sign_ms[recent++] = s->sign_ms[i];
    s->n_signs = recent;
    if (rp_n != p->rp_len || memcmp(rp, p->rp_id, rp_n)) { reply_error(o, "policy: relying party does not match policy"); return; }
    if (!(p->ops & 1u << operation)) {
        char why[64];
        snprintf(why, sizeof why, "policy: operation %s not allowed", QK_OP_NAMES[operation]);
        reply_error(o, why); return;
    }
    if (p->has_not_after) {
        int64_t now = qk_hal_unix_time();
        if (now < 0) { reply_error(o, "policy: no trusted clock for an expiring policy"); return; }
        if (now > p->not_after) { reply_error(o, "policy: policy has expired"); return; }
    }
    if ((long long)recent >= p->max_signs) { reply_error(o, "policy: rate limit exceeded"); return; }

    uint8_t extra[32], base[32]; size_t extra_n = 0;
    if (operation == QK_REGISTER) { qk_hal_sha256(extra, s->pk, s->alg->pk); extra_n = 32; }
    else if (account_change) {
        if (operation == QK_REVOKE) qk_revocation_binding(base, (qk_bytes){(const uint8_t *)revoke, revoke_n});
        else if (operation == QK_VETO) qk_veto_binding(base, (qk_bytes){(const uint8_t *)veto, veto_n});
        else qk_migration_binding(base, (qk_bytes){(const uint8_t *)t_id, t_id_n}, (qk_bytes){(const uint8_t *)t_alg, t_alg_n},
                                  (qk_bytes){target_pk, (size_t)t_pk_n}, (qk_bytes){target_ph, (size_t)t_ph_n});
        qk_history_binding(extra, base, head); extra_n = 32;
    }
    qk_bytes fields[7] = {
        {(const uint8_t *)rp, rp_n}, {(const uint8_t *)tx, tx_n}, {challenge, 32},
        {(const uint8_t *)s->id, s->id_len}, {(const uint8_t *)s->alg->name, strlen(s->alg->name)},
        {p->digest, 32}, {extra, extra_n},
    };
    size_t m = qk_message(message, sizeof message, operation, fields);
    size_t sig_n = 0;
    if (!m || qk_mldsa_sign(s->alg->name, signature, &sig_n, message, m, s->sk)) { reply_error(o, "signing failed"); return; }
    s->sign_ms[s->n_signs++] = now_ms;
    static char b64[QK_SIG_MAX * 2];
    qk_puts(o, "{\"ok\":true,\"signature\":\""); qk_put(o, b64, qk_b64e(signature, sig_n, b64)); qk_puts(o, "\"}");
}

/* -- dispatch and serve ------------------------------------------------------------------ */

static const char *const FIELDS_INFO[] = {"cmd", NULL};
static const char *const FIELDS_CREATE[] = {"cmd", "algorithm", "policy", "credential_id", NULL};
static const char *const FIELDS_PUBLIC[] = {"cmd", "credential_id", NULL};
static const char *const FIELDS_SIGN[] = {"cmd", "credential_id", "operation", "rp_id", "transaction_id", "challenge",
                                          "target", "revoke_target", "veto_change", "history_head", NULL};

static int only(const qj_doc *d, int root, const char *const *allowed) {
    for (int c = d->nodes[root].child; c >= 0; c = d->nodes[c].next) {
        int ok = 0;
        for (const char *const *a = allowed; *a; a++)
            if (strlen(*a) == d->nodes[c].key_len && !memcmp(*a, d->nodes[c].key, d->nodes[c].key_len)) ok = 1;
        if (!ok) return 0;
    }
    return 1;
}

static void dispatch(const qj_doc *d, int root, qk_out *o) {
    int cmd = qj_get(d, root, "cmd");
    const char *name = cmd >= 0 && d->nodes[cmd].type == QJ_STR ? d->nodes[cmd].str : "";
    size_t n = cmd >= 0 && d->nodes[cmd].type == QJ_STR ? d->nodes[cmd].str_len : 0;
#define IS(word) (n == sizeof(word) - 1 && !memcmp(name, word, n))
    const char *const *allowed = IS("info") ? FIELDS_INFO : IS("create") ? FIELDS_CREATE
                               : IS("public") ? FIELDS_PUBLIC : IS("sign") ? FIELDS_SIGN : NULL;
    if (!allowed) { reply_error(o, "unknown command"); return; }
    if (!only(d, root, allowed)) { reply_error(o, "unexpected field"); return; }
    if (IS("info")) {
        qk_puts(o, "{\"ok\":true,\"device_id\":"); qk_put_json_string(o, device_id, strlen(device_id)); qk_puts(o, "}");
    } else if (IS("create")) {
        cmd_create(d, root, o);
    } else if (IS("public")) {
        const char *id; size_t id_n;
        if (text(d, root, "credential_id", &id, &id_n)) { reply_error(o, MALFORMED); return; }
        slot *s = find(id, id_n);
        if (!s) reply_error(o, "unknown credential"); else public_reply(o, s);
    } else {
        cmd_sign(d, root, o);
    }
#undef IS
}

static void send_reply(const qk_out *o) {
    uint8_t header[4] = {(uint8_t)(o->len >> 24), (uint8_t)(o->len >> 16), (uint8_t)(o->len >> 8), (uint8_t)o->len};
    qk_hal_write(header, 4);
    qk_hal_write((const uint8_t *)o->buf, o->len);
}

void qk_serve(void) {
    static uint8_t frame[QK_MAX_FRAME];
    static char arena[QK_MAX_FRAME], reply[QK_REPLY_MAX];
    static qj_doc doc;
    doc.arena = arena; doc.arena_cap = sizeof arena;
    while (1) {
        qk_out o = {reply, 0, sizeof reply, 0};
        uint8_t header[4];
        int r = qk_hal_read(header, 4);
        if (r == 1) return; /* end of input */
        if (r) { reply_error(&o, "truncated header"); send_reply(&o); return; }
        size_t len = (size_t)header[0] << 24 | (size_t)header[1] << 16 | (size_t)header[2] << 8 | header[3];
        if (len > QK_MAX_FRAME) { reply_error(&o, "frame too large"); send_reply(&o); return; }
        if (len && qk_hal_read(frame, len)) { reply_error(&o, "truncated frame"); send_reply(&o); return; }
        int root = qj_parse(&doc, (const char *)frame, len);
        if (root < 0) { reply_error(&o, "invalid json"); send_reply(&o); return; }
        if (doc.nodes[root].type != QJ_OBJ) { reply_error(&o, "frame must be an object"); send_reply(&o); return; }
        dispatch(&doc, root, &o);
        if (o.overflow) reply_error(&o, "reply too large");
        send_reply(&o);
    }
}
