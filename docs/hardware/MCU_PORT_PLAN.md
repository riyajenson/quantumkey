# MCU Port Plan for the QuantumKey Token (Phase 8, E-06, B-01)

**Status:** 2026-12-21. *Planned.* No board has run this firmware. What exists is a portable C core of the token and a host simulation of it (`firmware/token/`). Nothing here is evidence of hardware isolation; blocker B-01 stays open.

## 1. What exists now (implemented, simulated)

| Part | File | State |
|---|---|---|
| Framed protocol, command dispatch (`info`, `create`, `public`, `sign`; no export, no raw signing) | `firmware/token/src/token.c` | Implemented in C99, no heap |
| Canonical message with the v1/v2 domain tags, the four bindings, canonical-policy parsing and checks | `firmware/token/src/proto.c` | Implemented |
| Bounded JSON reader, strict base64url, hex | `src/json.c`, `src/codec.c` | Implemented |
| Hardware abstraction (transport, RNG, clocks, SHA-256, ML-DSA) | `firmware/token/include/qk_hal.h` | Interface |
| Host HAL: stdin/stdout framing, OpenSSL SHA-256, liboqs ML-DSA | `firmware/token/hal/host_liboqs.c` | Simulation only |

**Simulation evidence.** The Docker image builds the core for the host (`make -C firmware/token`, `-Wall -Wextra -Werror`). `tests/firmware/test_token_contract.py` then runs one contract against both the Python virtual token and the C binary:
- registration, login and software-to-token migration through the relying party, for ML-DSA-44/65/87;
- enrollment and a v2 revocation signed by the token;
- a check that every operation's signature verifies over the reference canonical message;
- policy enforcement inside the token;
- frame-by-frame equality of refusal messages with the Python token;
- broken and oversized frames.

The relying party rebuilds every message itself, so a passing login shows that the C encoder produces exactly the specified bytes. This meets the Phase 8 gate *in simulation*: two implementations of the token pass the same signing-contract tests, and the server cannot tell which one signed.

**Known differences from the Python token.** Each one makes the C token fail closed; none makes it accept something the Python token refuses.
- Text fields must be ASCII and at most 256 bytes.
- Binaries are bounded by the ML-DSA-87 sizes.
- A policy may not ask for more than 64 signatures per minute.
- JSON deeper than 32 levels is refused as invalid.
- A policy with an expiry is refused when the device has no trusted clock.

## 2. Target choice

| Board | For | Against | Use |
|---|---|---|---|
| Raspberry Pi Pico 2 (RP2350, Cortex-M33) | TRNG, secure boot, OTP for a device key, Arm TrustZone-M, USB device, 520 KB SRAM | External flash: keys at rest need encryption under an OTP-held key | **First target** |
| Raspberry Pi Pico (RP2040, Cortex-M0+) | Cheap; enough SRAM (264 KB) for a functional demo | No TRNG (ring-oscillator bit only), no secure boot, external flash, no DSP instructions (slow NTT) | Functional demo only (see `phase-1/02-crypto-hardware-riya/hardware-constraints.md`) |
| STM32U5 (Cortex-M33) | TRNG, TrustZone-M, hardware unique key, internal flash, pqm4-class M4/M33 performance | Board cost; more porting work | Hardened follow-up |

## 3. RAM budget (estimate, to be measured)

The host build sizes its buffers generously: 408,736 B of static data (measured), mostly the 64 KiB frame and JSON arena. A board build lowers them with `-D`:

| Item | Host default | Board setting | Bytes |
|---|---|---|---|
| Frame (`QK_MAX_FRAME`) | 65,536 | 16,384 | 16,384 |
| JSON arena (same as frame) | 65,536 | 16,384 | 16,384 |
| JSON nodes (`QJ_MAX_NODES`, about 56 B each) | 1,024 | 128 | about 7,200 |
| Reply (`QK_REPLY_MAX`) | 32,768 | 8,192 (ML-DSA-87 signature in base64 is 6,170) | 8,192 |
| Credential slots (`QK_MAX_CREDENTIALS`, about 9.4 KB each with keys in RAM) | 8 | 2 RAM-resident, more in flash | about 18,800 |
| Message, signature and base64 scratch | — | — | about 22,000 |
| **Token core, static** | | | **113,184 B bss + 1,088 B data, measured** (2026-12-21, x86-64 host build with the board settings above, GCC 12 `-O2`; code 22.7 KB). An Arm build has 4-byte pointers and will be somewhat smaller |
| ML-DSA signing stack (implementation dependent, unmeasured; pre-standard Dilithium3 on Cortex-M4 needed 10.5–54 KB) | | | 10–60 KB |

Total: about 125–175 KB, which fits the RP2350 (520 KB) and the RP2040 (264 KB). The core's static size is measured on the host, not on a board, and the ML-DSA stack is not measured at all. Step 5 measures both on the device (stack painting plus the linker map).

## 4. Port steps and acceptance criteria

1. **Board bring-up.** Pico SDK project that compiles `src/` unchanged with a board HAL. *Accept:* a debug build boots and answers `info` over USB CDC.
2. **ML-DSA on the device.** Use mldsa-native or PQClean's clean ML-DSA (pure C) behind `qk_mldsa_keypair` and `qk_mldsa_sign`; pqm4's assembly only where the core matches. *Accept:* the device reproduces the 75 ACVP keyGen and 90 sigGen vectors (`tests/data/acvp/`), fed through the same randomness-injection approach as `tests/protocol/test_acvp_seeded.py`.
3. **Transport HAL.** USB CDC with the same 4-byte big-endian framing. The host side is `VirtualToken(command=...)` pointed at a small serial bridge; the bridge needs pyserial, a new dependency to be added to the lockfile in its own commit. *Accept:* `tests/firmware/test_token_contract.py` passes against the board unchanged.
4. **Randomness and time.** RP2350 TRNG, conditioned with SHA-256 and health-tested. No RTC is trusted, so `qk_hal_unix_time` returns -1 and expiring policies are refused (already implemented and tested in simulation). *Accept:* a startup health test of the TRNG; a refusal test for an expiring policy.
5. **Measurements (E-06).** Peak RAM per command, flash size, and keygen, sign and full-frame latency for ML-DSA-44/65/87; USB transfer time for the largest frames. *Accept:* raw results in `docs/evaluation/` with board, clock, compiler, flags and commit.
6. **Persistence.** Credentials in flash, encrypted under a key derived from OTP (RP2350) or the hardware unique key (STM32U5), with wear levelling and an atomic slot update. *Accept:* power-cut tests during `create` lose at most the credential being created.
7. **User presence.** A button press is required before every `sign` (`qk_hal_user_presence`, to add), with an LED. This is the token half of FR-14/R-17. A protocol flag is a separate decision under ADR 0004. *Accept:* a sign request times out without a press.
8. **Hardening review.** Secure boot with signed updates and anti-rollback; debug port locked in release builds; side-channel and fault review of the ML-DSA build. *Accept:* a written review. Until then, no claim of key isolation.

## 5. What stays out of scope

Tamper resistance, certification, FPGA acceleration (E-08 waits for a measured bottleneck), and any WebAuthn/CTAP transport.
