# ADR 0009 — Stable team member-device key grants

**Status:** Implemented in the server draft; PostgreSQL CI and client integration pending.

## Context

First-device initialization only establishes an owner's epoch-one wrap. The
legacy publication route upserts ciphertexts and has a different authority
model, so it must not be used to add devices to a stable team vault. A team
member should obtain the shared vault key from their enrolled device, not
from a separate copy of host passwords or the owner's local keychain.

## Decision

An admin device that already holds the current epoch can explicitly grant it
to a distinct, enrolled device of an active vault member. The request is
signed over vault ID, epoch, sender, recipient, and exact wrap bytes. The
client wraps to the verified recipient public key. The grant never exposes a
plaintext vault key to the server. It writes a single immutable
`(vault, epoch, recipient)` row and metadata-only audit event under the vault
write lock, and rechecks active membership and user/device state. An exact
retry by the same grantor reads its existing result without another audit
event; any different request is rejected rather than overwriting the row.

## Consequences

No new database rows are required for the capability itself, and no migration
is needed. The route is optional and advertised as `stable_team_member_key_v1`.
Legacy and initial owner workflows remain separate. This does not automate
granting devices at invitation acceptance, rotate or recover lost keys, or
prove the server-supplied recipient directory against a malicious operator.
