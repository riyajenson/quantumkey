/* Canonical signed message, bindings and signing policy: byte-for-byte the
 * same as quantumkey/protocol/{message,migration,policy}.py. */
#ifndef QK_PROTO_H
#define QK_PROTO_H
#include <stddef.h>
#include <stdint.h>
#include "qk_token.h"

enum { QK_REGISTER = 1, QK_LOGIN, QK_MIGRATE, QK_ENROLL, QK_REVOKE, QK_VETO };
extern const char *const QK_OP_NAMES[7]; /* index 1..6 */

typedef struct { const uint8_t *p; size_t n; } qk_bytes;

/* Domain tag (v1 for register and login, v2 for account changes: ADR 0013),
 * operation byte, then rp_id, transaction_id, challenge, credential_id,
 * algorithm, policy_hash, extra, each as a 4-byte big-endian length and bytes.
 * Returns the length written, or 0 if `cap` is too small. */
size_t qk_message(uint8_t *out, size_t cap, int operation, const qk_bytes fields[7]);

void qk_migration_binding(uint8_t out[32], qk_bytes credential_id, qk_bytes algorithm,
                          qk_bytes public_key, qk_bytes policy_hash);
void qk_revocation_binding(uint8_t out[32], qk_bytes target);
void qk_veto_binding(uint8_t out[32], qk_bytes change_id);
void qk_history_binding(uint8_t out[32], const uint8_t base[32], const uint8_t head[32]);

#define QK_POLICY_MAX 1024
typedef struct {
    char rp_id[QK_MAX_TEXT + 1]; size_t rp_len;
    unsigned ops;                  /* bit k set: operation k allowed */
    int has_not_after; long long not_after;
    long long max_signs, delay_seconds, quorum;
    uint8_t canonical[QK_POLICY_MAX]; size_t canonical_len;
    uint8_t digest[32];
} qk_policy;

/* Parse canonical policy bytes. Returns 0, or -1 if malformed or not canonical. */
int qk_policy_parse(qk_policy *policy, const uint8_t *data, size_t len);
#endif
