# ADR 0014: Operational audit events as structured log lines

**Status:** Accepted
**Date:** 2026-12-21

## Context

Phase 6 asks for audit events. The account log (ADR 0011) records account *changes* with the signatures behind them, for devices to verify. It records nothing about logins, failed attempts, malformed requests or rate-limit hits, which are what an operator needs to notice brute force, flooding or a misbehaving client.

## Decision

The relying party writes one JSON object per event to the Python logger `quantumkey.audit` at level INFO (`quantumkey/server/app.py`):

| Event | When | Fields besides `event`, `time`, `client` |
|---|---|---|
| `register` | `register/complete` succeeded | `username`, `credential_id` |
| `login` | `login/complete` succeeded | `username`, `credential_id` |
| `logout` | session ended | `username`, `credential_id` |
| `migrate`, `enroll`, `revoke` | the change was accepted | `credential_id`, `status`, `change_id` if pending |
| `veto` | a pending change was cancelled | `change_id`, `status` |
| `refused` | any protocol error or malformed body | `route`, `status`, `code` (`invalid_request` for schema errors) |
| `rate_limited`, `request_too_large`, `length_required` | the request guard refused before reading the body | `route` |

`client` is the socket peer's IP, the same address the rate limiter counts. Events never carry an invite, session token, signature, public key, challenge or PIN (`test_no_event_carries_a_secret`).

## Rationale

A log stream rather than a database table: a flood of refused requests should not also become a flood of database writes, and operators already route, rotate and retain logs with standard tools (handlers, journald, a collector). The account log stays the integrity-relevant record; these events are for operations and carry no integrity guarantee.

## Consequences

- Nothing is recorded unless the deployment configures a handler for `quantumkey.audit` (uvicorn's default logging config does not print INFO from this logger). `docs/API_CONTRACTS.md` documents how.
- Events can be lost or altered by whoever controls the server or its log pipeline; they are not tamper-evident.
- Usernames and client IPs are personal data in many jurisdictions; retention is the operator's decision.
