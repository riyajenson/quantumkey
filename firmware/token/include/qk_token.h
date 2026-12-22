/* QuantumKey token core: the same framed protocol, structured-request signing
 * and policy enforcement as quantumkey/authenticator/token.py and core.py. */
#ifndef QK_TOKEN_H
#define QK_TOKEN_H

#include <stddef.h>
#include <stdint.h>

#ifndef QK_MAX_FRAME
#define QK_MAX_FRAME 65536    /* bytes of JSON per frame, as token.MAX_FRAME */
#endif
#ifndef QK_MAX_CREDENTIALS
#define QK_MAX_CREDENTIALS 8  /* RAM slots; a board would keep them in protected flash */
#endif
#ifndef QK_MAX_TEXT
#define QK_MAX_TEXT 256       /* longest string field (ids, rp_id, algorithm) */
#endif
#ifndef QK_MAX_RATE
#define QK_MAX_RATE 64        /* largest max_signs_per_minute this device can enforce */
#endif
/* A board build sets the limits above with -D to fit its RAM (docs/hardware/MCU_PORT_PLAN.md). */
#ifndef QK_REPLY_MAX
#define QK_REPLY_MAX 32768
#endif
#define QK_PK_MAX 2592        /* ML-DSA-87 public key */
#define QK_SK_MAX 4896        /* ML-DSA-87 secret key */
#define QK_SIG_MAX 4627       /* ML-DSA-87 signature */

/* Serve frames until end of input or a framing error (which is answered first). */
void qk_serve(void);

/* Reset all state (credentials, device id). Called once at boot. */
void qk_init(void);

#endif
