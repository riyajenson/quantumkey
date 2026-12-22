#include "proto.h"

#include <string.h>

#include "codec.h"
#include "json.h"
#include "qk_hal.h"

const char *const QK_OP_NAMES[7] = {"", "register", "login", "migrate", "enroll", "revoke", "veto"};
static const char DOMAIN_V1[] = "QuantumKey/v1"; /* followed by 0x00 */
static const char DOMAIN_V2[] = "QuantumKey/v2";

static void be32(uint8_t *out, size_t v) {
    out[0] = (uint8_t)(v >> 24); out[1] = (uint8_t)(v >> 16); out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v;
}

size_t qk_message(uint8_t *out, size_t cap, int operation, const qk_bytes fields[7]) {
    const char *domain = operation >= QK_MIGRATE ? DOMAIN_V2 : DOMAIN_V1;
    size_t need = 14 + 1, pos = 0;
    for (int i = 0; i < 7; i++) need += 4 + fields[i].n;
    if (need > cap) return 0;
    memcpy(out, domain, 13); out[13] = 0; pos = 14;
    out[pos++] = (uint8_t)operation;
    for (int i = 0; i < 7; i++) {
        be32(out + pos, fields[i].n); pos += 4;
        if (fields[i].n) memcpy(out + pos, fields[i].p, fields[i].n);
        pos += fields[i].n;
    }
    return pos;
}

/* SHA-256 over length-prefixed parts, with an optional tag in front. */
static void prefixed_hash(uint8_t out[32], const char *tag, size_t tag_len, const qk_bytes *parts, int n) {
    static uint8_t buf[QK_PK_MAX + 4 * 4 + 3 * (QK_MAX_TEXT + 64) + 16];
    size_t pos = 0;
    memcpy(buf, tag, tag_len); pos = tag_len;
    for (int i = 0; i < n; i++) {
        be32(buf + pos, parts[i].n); pos += 4;
        memcpy(buf + pos, parts[i].p, parts[i].n); pos += parts[i].n;
    }
    qk_hal_sha256(out, buf, pos);
}

void qk_migration_binding(uint8_t out[32], qk_bytes credential_id, qk_bytes algorithm,
                          qk_bytes public_key, qk_bytes policy_hash) {
    qk_bytes parts[4] = {credential_id, algorithm, public_key, policy_hash};
    prefixed_hash(out, "", 0, parts, 4);
}

void qk_revocation_binding(uint8_t out[32], qk_bytes target) { prefixed_hash(out, "", 0, &target, 1); }

void qk_veto_binding(uint8_t out[32], qk_bytes change_id) { prefixed_hash(out, "veto\0", 5, &change_id, 1); }

void qk_history_binding(uint8_t out[32], const uint8_t base[32], const uint8_t head[32]) {
    uint8_t buf[8 + 32 + 32];
    memcpy(buf, "history\0", 8); memcpy(buf + 8, head, 32); memcpy(buf + 40, base, 32);
    qk_hal_sha256(out, buf, sizeof buf);
}

/* -- policy ---------------------------------------------------------------------- */

static int int_member(const qj_doc *d, int obj, const char *key, int required, long long fallback, long long *out) {
    int n = qj_get(d, obj, key);
    if (n < 0) { if (required) return -1; *out = fallback; return 0; }
    if (d->nodes[n].type != QJ_INT) return -1; /* bools, floats, null and strings are refused */
    *out = d->nodes[n].num;
    return 0;
}

int qk_policy_parse(qk_policy *policy, const uint8_t *data, size_t len) {
    static qj_doc doc;
    static char arena[QK_POLICY_MAX * 2];
    if (len > QK_POLICY_MAX) return -1;
    memset(policy, 0, sizeof *policy);
    doc.arena = arena; doc.arena_cap = sizeof arena;
    int root = qj_parse(&doc, (const char *)data, len);
    if (root < 0 || doc.nodes[root].type != QJ_OBJ) return -1;

    int ops = qj_get(&doc, root, "allowed_ops");
    if (ops < 0 || doc.nodes[ops].type != QJ_ARR) return -1;
    for (int c = doc.nodes[ops].child; c >= 0; c = doc.nodes[c].next) {
        if (doc.nodes[c].type != QJ_STR) return -1;
        int found = 0;
        for (int k = 1; k <= 6; k++)
            if (strlen(QK_OP_NAMES[k]) == doc.nodes[c].str_len && !memcmp(QK_OP_NAMES[k], doc.nodes[c].str, doc.nodes[c].str_len)) {
                policy->ops |= 1u << k; found = 1;
            }
        if (!found) return -1;
    }
    if (!policy->ops) return -1;

    int rp = qj_get(&doc, root, "rp_id");
    if (rp < 0 || doc.nodes[rp].type != QJ_STR || !doc.nodes[rp].str_len || doc.nodes[rp].str_len > QK_MAX_TEXT) return -1;
    memcpy(policy->rp_id, doc.nodes[rp].str, doc.nodes[rp].str_len);
    policy->rp_len = doc.nodes[rp].str_len;
    for (size_t i = 0; i < policy->rp_len; i++)
        if ((unsigned char)policy->rp_id[i] >= 0x80) return -1; /* ASCII only on this device */

    int na = qj_get(&doc, root, "not_after");
    if (na < 0) return -1;
    if (doc.nodes[na].type == QJ_INT) { policy->has_not_after = 1; policy->not_after = doc.nodes[na].num; }
    else if (doc.nodes[na].type != QJ_NULL) return -1;
    if (int_member(&doc, root, "max_signs_per_minute", 1, 0, &policy->max_signs) || policy->max_signs < 1) return -1;
    if (int_member(&doc, root, "delay_seconds", 0, 0, &policy->delay_seconds)
        || policy->delay_seconds < 0 || policy->delay_seconds > 30LL * 24 * 3600) return -1;
    if (int_member(&doc, root, "quorum", 0, 1, &policy->quorum) || policy->quorum < 1 || policy->quorum > 8) return -1;

    /* Re-encode canonically (sorted keys, no whitespace, optional fields only when
     * set) and require the input to be exactly that, as Policy.from_bytes does. */
    char text[QK_POLICY_MAX + 1];
    qk_out o = {text, 0, sizeof text, 0};
    qk_puts(&o, "{\"allowed_ops\":[");
    static const int sorted[6] = {QK_ENROLL, QK_LOGIN, QK_MIGRATE, QK_REGISTER, QK_REVOKE, QK_VETO};
    int first = 1;
    for (int i = 0; i < 6; i++)
        if (policy->ops & 1u << sorted[i]) {
            if (!first) qk_puts(&o, ",");
            qk_put_json_string(&o, QK_OP_NAMES[sorted[i]], strlen(QK_OP_NAMES[sorted[i]]));
            first = 0;
        }
    qk_puts(&o, "]");
    if (policy->delay_seconds) { qk_puts(&o, ",\"delay_seconds\":"); qk_put_int(&o, policy->delay_seconds); }
    qk_puts(&o, ",\"max_signs_per_minute\":"); qk_put_int(&o, policy->max_signs);
    qk_puts(&o, ",\"not_after\":");
    if (policy->has_not_after) qk_put_int(&o, policy->not_after); else qk_puts(&o, "null");
    if (policy->quorum != 1) { qk_puts(&o, ",\"quorum\":"); qk_put_int(&o, policy->quorum); }
    qk_puts(&o, ",\"rp_id\":"); qk_put_json_string(&o, policy->rp_id, policy->rp_len);
    qk_puts(&o, "}");
    if (o.overflow || o.len != len || memcmp(o.buf, data, len)) return -1;
    memcpy(policy->canonical, data, len);
    policy->canonical_len = len;
    qk_hal_sha256(policy->digest, data, len);
    return 0;
}
