# Shellumi Server — API Documentation (v1)

Base Path: `/`

All JSON error responses use standard status codes and the following body structure:

```json
{
  "error_code": "STRING_CODE",
  "message": "Human readable explanation",
  "request_id": "optional-uuid"
}
```

---

### Opt-in stable group records

Capability: `vault_record_format_fence_v1`. To opt in when creating a new vault, include
`"record_format": "stable_group_graph_v1"` with the existing create fields. Create, list,
and detail responses repeat this field for opted-in vaults; legacy responses omit it.
The format is immutable and cannot be changed by PATCH. Existing vaults remain legacy.

For opted-in vaults send `X-Shellumi-Record-Format: stable_group_graph_v1` once on
every commit, changes page and snapshot (both the latest alias and the revision route).
Fenced reads also require `X-Device-Id` for an active device owned by the authenticated
member. Legacy vaults must omit the format header. Missing, duplicate or incompatible
format acknowledgments are rejected with HTTP 409 `VAULT_RECORD_FORMAT_MISMATCH` for
authorized callers. No members, roles or key-envelope scopes change.

A `group_graph_v1` mutation stores one opaque group (including future client-owned
parent and Windows/SSH identity links), addressed by a lowercase, hyphenated, non-nil
UUID. Legacy `group` mutations are not allowed in an opted-in vault;
`group_graph_v1` is not allowed in a legacy vault. Active records in opted-in vaults
require a direct-DEK `aes256gcm_dek_v1` envelope at format version 1, with matching
key epoch and no recovery KDF parameters. Clients, not the server, authenticate and
validate the decrypted topology, identity links, and record ID. This server capability
is a wire/storage fence, not proof a Desktop client supports the format.

A server advertising `vault_head_cas_v1` requires a canonical `base_cursor`
(`seq:0` at an empty head) for every new commit to a stable-group vault.
The server compares the cursor under the same lock as the record update.
Missing or malformed values return `400 INVALID_CURSOR`; a different head returns
`409 STALE_VAULT_HEAD` without applying any mutations. Pull and revalidate the
whole graph before preparing a new request. An exact authorized retry can still
return its original acknowledgement, even when the head has advanced. The
cursor is part of the idempotent request identity for new fenced commits.
Legacy vaults do not acquire the new precondition.

For a **team** vault using this record format, negotiate
`stable_team_key_bootstrap_v1` before using
`POST /api/v1/vaults/{id}/keys/initialize`. An active owner device sends
`wrapped_dek`, `ephemeral_public_key`, and `device_signature` via Bearer auth,
`X-Device-Id`, and the stable record-format header. All three fields are
standard padded Base64. The Ed25519 signature covers the following byte
concatenation: ASCII `shellumi-stable-team-key-bootstrap-v1` and one NUL byte,
16 vault UUID bytes, 16 sending/receiving device UUID bytes, 60 wrapped bytes
(12-byte nonce, 32-byte ciphertext, 16-byte tag), and 32 ephemeral key bytes.
This uses the existing X25519/AES-GCM vault/epoch 1 key wrapping format.

A first valid request returns 201; the same authorized device sending the same
wrap gets 200, including after writes at epoch 1. Both return `vault_id` and
`epoch: 1`. A different wrap, or first initialization after records exist,
returns `409 INITIAL_VAULT_KEY_UNAVAILABLE`. Read back via the existing
device-scoped `GET /keys/envelopes?epoch=1` route and verify local unwrap before
enabling Desktop writes. A writing device without its current wrap receives
`409 INITIAL_VAULT_KEY_REQUIRED`. Legacy upsert/rotation are not usable for
stable-team vaults. Member-device key distribution and safe rotation are not
part of this bootstrap. Legacy and stable-format **personal** vault key
behavior is unchanged.


### Stable team member-device key grant

If capabilities include `stable_team_member_key_v1`, an enrolled owner or
administrator who already has their own wrap can authorize one active member
device via `POST /api/v1/vaults/{id}/keys/member-envelope`. Send Bearer auth,
`X-Device-Id` for the sender, and `X-Shellumi-Record-Format: stable_group_graph_v1`.
The recipient device must differ from the sender and belong to a current active
member of this vault (including an accepted invite). Use the current vault epoch:

```json
{
  "epoch": 1,
  "recipient_device_id": "46f67b1a-4a84-4361-95a3-fab377eb786e",
  "wrapped_dek": "<Base64 of 60 bytes>",
  "ephemeral_public_key": "<Base64 of 32 bytes>",
  "device_signature": "<Base64 of 64 Ed25519 signature bytes>"
}
```

The signed preimage concatenates ASCII `shellumi-stable-team-member-key-v1`
and one NUL byte, the 16 vault UUID bytes, the epoch as unsigned 32-bit
big-endian, the 16 sending device UUID bytes, the 16 receiving device UUID bytes,
the decoded 60 bytes of the wrap, and the decoded 32 ephemeral key bytes. Use the
same X25519/AES-GCM key wrapping format as initialization. Bind it to the recipient's
verified public key. The server receives no plaintext key.

Returns 201 on the insert and 200 for the same authorized request repeated.
Both responses return `vault_id`, `epoch`, and `recipient_device_id`. A
different wrap or sender cannot replace an existing entry at that epoch
(`409 MEMBER_KEY_ENVELOPE_CONFLICT`). Epoch mismatch uses the existing
`STALE_KEY_EPOCH` / `FUTURE_KEY_EPOCH` codes; a sender without a wrap for its own
device gets `409 INITIAL_VAULT_KEY_REQUIRED`. An inactive or non-member
recipient is not enumerable through this route. The recipient retrieves its
own row with the existing `GET /api/v1/vaults/{id}/keys/envelopes?epoch=1`
(substitute the actual epoch). It must authenticate the fetched scope and open
the wrap locally. Rotation, recovery of lost owner keys, and legacy format
vaults are outside this grant protocol.

## 1. System & Health

### Health Liveness
- **Path:** `GET /health/live`
- **Auth:** None
- **Response:** `200 OK`
```json
{
  "status": "ok",
  "service": "shellumi-server",
  "version": "0.1.0",
  "details": null
}
```

### Health Readiness
- **Path:** `GET /health/ready`
- **Auth:** None
- **Response:** `200 OK`
```json
{
  "status": "ok",
  "service": "shellumi-server",
  "version": "0.1.0",
  "details": "System ready"
}
```

### Server Capabilities
- **Path:** `GET /api/v1/capabilities`
- **Auth:** None
- **Response:** `200 OK`
```json
{
  "server_version": "0.1.0",
  "protocol_version": 1,
  "min_protocol_version": 1,
  "supported_features": ["vault_sync_v1", "device_auth", "team_sharing"],
  "supported_e2ee_suites": ["x25519_hkdf_aes256gcm", "argon2id_aes256gcm_legacy"],
  "limits": {
    "max_request_bytes": 10485760,
    "max_record_bytes": 1048576,
    "max_mutations_per_commit": 100
  }
}
```

---

## 2. Bootstrap & Authentication

### One-Time Bootstrap
- **Path:** `POST /api/v1/bootstrap`
- **Auth:** None (or optional bootstrap token if configured)
- **Request Body:**
```json
{
  "admin_username": "sysadmin",
  "admin_email": "admin@example.com",
  "admin_password": "Password123!",
  "org_name": "My Organization",
  "bootstrap_token": null
}
```
- **Response:** `201 Created`
```json
{
  "org_id": "019abcde-...",
  "user_id": "019abcde-...",
  "username": "sysadmin",
  "email": "admin@example.com",
  "access_token": "ey...",
  "refresh_token": "a1b2...",
  "expires_in_secs": 900
}
```
- **Errors:** `409 Conflict` (`BOOTSTRAP_ALREADY_CONSUMED`) if already bootstrapped.

### User Login
- **Path:** `POST /api/v1/auth/login`
- **Auth:** None
- **Request Body:**
```json
{
  "identifier": "sysadmin",
  "password": "Password123!",
  "device_id": null
}
```
- **Response:** `200 OK`
```json
{
  "user_id": "019abcde-...",
  "username": "sysadmin",
  "email": "admin@example.com",
  "access_token": "ey...",
  "refresh_token": "a1b2...",
  "expires_in_secs": 900
}
```

### Refresh Token Rotation
- **Path:** `POST /api/v1/auth/refresh`
- **Auth:** None
- **Request Body:**
```json
{
  "refresh_token": "a1b2..."
}
```
- **Response:** `200 OK`
```json
{
  "access_token": "ey...",
  "refresh_token": "c3d4...",
  "expires_in_secs": 900
}
```
- **Errors:** `403 Forbidden` (`TOKEN_REUSE_DETECTED`) if an already rotated token is re-presented.

### Logout
- **Path:** `POST /api/v1/auth/logout`
- **Auth:** Bearer Token
- **Request Body:**
```json
{
  "refresh_token": "c3d4..."
}
```
- **Response:** `200 OK`
- A supplied refresh token revokes only its session; omitting it revokes all sessions for the authenticated user. Active notification sockets for revoked sessions close.

### Current User Profile
- **Path:** `GET /api/v1/me`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
{
  "user_id": "019abcde-...",
  "username": "sysadmin",
  "email": "admin@example.com",
  "organizations": [
    {
      "org_id": "019abcde-...",
      "org_name": "My Organization",
      "role": "owner"
    }
  ]
}
```

---

## 3. Device Management

### List Registered Devices
- **Path:** `GET /api/v1/devices`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
[
  {
    "device_id": "019abcde-...",
    "user_id": "019abcde-...",
    "device_name": "MacBook Pro",
    "signing_public_key": "base64-ed25519-public-key",
    "agreement_public_key": "base64-x25519-public-key",
    "created_at": 1700000000,
    "last_seen_at": 1700000000,
    "revoked_at": null
  }
]
```

### Register Device
- **Path:** `POST /api/v1/devices`
- **Auth:** Bearer Token
- **Request Body:**
```json
{
  "device_name": "MacBook Pro",
  "signing_public_key": "base64-ed25519-public-key",
  "agreement_public_key": "base64-x25519-public-key"
}
```
- **Response:** `201 Created`

### Revoke Device
- **Path:** `DELETE /api/v1/devices/{id}`
- **Auth:** Bearer Token
- **Response:** `204 No Content`

---

## 4. Vault Management

### List Accessible Vaults
- **Path:** `GET /api/v1/vaults`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
{
  "vaults": [
    {
      "vault_id": "019abcde-...",
      "tenant_id": "019abcde-...",
      "owner_id": "019abcde-...",
      "vault_type": "personal",
      "encrypted_name": "base64-encrypted-metadata",
      "active_key_epoch": 1,
      "server_sequence": 42,
      "role": "owner",
      "created_at": 1700000000,
      "updated_at": 1700000100
    }
  ]
}
```

### Create Vault
- **Path:** `POST /api/v1/vaults`
- **Auth:** Bearer Token
- **Request Body:**
```json
{
  "name": "My Vault",
  "encrypted_name": "base64-metadata",
  "vault_type": "personal"
}
```
- **Response:** `201 Created` (VaultResponse)

### Get Vault Details
- **Path:** `GET /api/v1/vaults/{id}`
- **Auth:** Bearer Token
- **Response:** `200 OK` (VaultResponse)
- **Errors:** `404 Not Found` if inaccessible or deleted.

### Update Vault Metadata
- **Path:** `PATCH /api/v1/vaults/{id}`
- **Auth:** Bearer Token (Owner or Administrator)
- **Request Body:**
```json
{
  "encrypted_name": "new-encrypted-metadata"
}
```
- **Response:** `200 OK` (VaultResponse)

### Delete Vault
- **Path:** `DELETE /api/v1/vaults/{id}`
- **Auth:** Bearer Token (Owner only)
- **Response:** `200 OK` `{"status": "deleted"}`

---

## 5. Synchronization & Commits

### Commit Batch of Mutations
- **Path:** `POST /api/v1/vaults/{id}/commits`
- **Auth:** Bearer Token
- **Headers:** `X-Device-Id: <uuid>`
- **Request Body:**
```json
{
  "protocol_version": 1,
  "vault_id": "019abcde-...",
  "idempotency_key": "unique-client-mutation-uuid",
  "base_cursor": "seq:41",
  "mutations": [
    {
      "object_id": "host-1",
      "entity_type": "host",
      "expected_revision": 0,
      "deleted": false,
      "key_epoch": 1,
      "device_counter": 1,
      "encrypted_envelope": {
        "salt": "base64-salt",
        "nonce": "base64-nonce",
        "ciphertext": "base64-ciphertext-with-tag",
        "associated_data": "host:host-1",
        "kdf_iterations": 600000
      },
      "device_signature": "base64-ed25519-signature"
    }
  ]
}
```
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "commit_sequence": 42,
  "next_cursor": "seq:42",
  "applied": [
    {
      "object_id": "host-1",
      "assigned_revision": 1,
      "server_sequence": 42,
      "deleted": false
    }
  ]
}
```
- **Errors:**
  - `403 Forbidden` (`INVALID_SIGNATURE`) if device signature does not verify.
  - `409 Conflict` (`REVISION_CONFLICT`) if an object's current revision does not match `expected_revision`.
  - `409 Conflict` (`IDEMPOTENCY_CONFLICT`) if the same idempotency key is reused with a different payload.

### Delta Changes Feed
- **Path:** `GET /api/v1/vaults/{id}/changes?since=0&limit=100`
- **Auth:** Bearer Token
- **Query Parameters:**
  - `since`: Sequence number after which to fetch changes (default 0).
  - `cursor`: Alternative cursor token format `seq:{N}`.
  - `limit`: Number of records to return (1 to 500, default 100).
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "latest_sequence": 42,
  "next_cursor": "seq:42",
  "has_more": false,
  "records": [
    {
      "sequence": 42,
      "object_id": "host-1",
      "entity_type": "host",
      "revision": 1,
      "deleted": false,
      "author_device_id": "019abcde-...",
      "encrypted_envelope": {
        "salt": "base64-salt",
        "nonce": "base64-nonce",
        "ciphertext": "base64-ciphertext",
        "associated_data": "host:host-1",
        "kdf_iterations": 600000
      },
      "updated_at": 1700000100
    }
  ]
}
```

### Full Recovery Snapshot
- **Path:** `GET /api/v1/vaults/{id}/snapshots/{revision}`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "server_sequence": 42,
  "records": [ ... ]
}
```

---

## 4. Team Vaults, Collaboration & E2EE Keys

### List Vault Members
- **Path:** `GET /api/v1/vaults/{id}/members`
- **Auth:** Bearer Token (any member: Owner, Administrator, Editor, Viewer)
- **Response:** `200 OK`
```json
{
  "members": [
    {
      "vault_id": "019abcde-...",
      "user_id": "019abcde-...",
      "username": "alice",
      "role": "owner",
      "joined_at": 1700000000
    }
  ]
}
```

### Add or Update Vault Member
- **Path:** `POST /api/v1/vaults/{id}/members`
- **Auth:** Bearer Token (Owner or Administrator)
- **Request Body:**
```json
{
  "user_id": "019abcde-...",
  "role": "editor"
}
```
- **Response:** `200 OK`
- **Errors:**
  - `403 Forbidden` (`PERMISSION_DENIED`) if caller is not an Owner/Administrator or an Administrator attempts to assign Owner/Administrator.
  - `409 Conflict` (`CANNOT_REVOKE_LAST_OWNER`) if updating the sole owner to a non-owner role.

### Remove Vault Member
- **Path:** `DELETE /api/v1/vaults/{id}/members/{user_id}`
- **Auth:** Bearer Token (Owner or Administrator)
- **Response:** `204 No Content`
- **Errors:**
  - `409 Conflict` (`CANNOT_REVOKE_LAST_OWNER`) if attempting to remove the sole owner.
  - `403 Forbidden` (`PERMISSION_DENIED`) if an Administrator attempts to remove an Owner or another Administrator.

### Create One-Time Invitation
- **Path:** `POST /api/v1/vaults/{id}/invites`
- **Auth:** Bearer Token (Owner or Administrator)
- **Request Body:**
```json
{
  "role": "editor",
  "recipient_email": "colleague@example.com",
  "ttl_secs": 86400
}
```
- **Response:** `201 Created`
```json
{
  "invite_id": "019abcde-...",
  "vault_id": "019abcde-...",
  "role": "editor",
  "invite_token": "a1b2c3d4e5f6... (256-bit random hex)",
  "recipient_email": "colleague@example.com",
  "expires_at": 1700086400,
  "created_at": 1700000000
}
```

### List Active Invitations
- **Path:** `GET /api/v1/vaults/{id}/invites`
- **Auth:** Bearer Token (Owner or Administrator)
- **Response:** `200 OK` (Note: `invite_token` is never returned after creation)
```json
{
  "invites": [
    {
      "invite_id": "019abcde-...",
      "vault_id": "019abcde-...",
      "role": "editor",
      "recipient_email": "colleague@example.com",
      "expires_at": 1700086400,
      "created_at": 1700000000
    }
  ]
}
```

### Revoke Invitation
- **Path:** `DELETE /api/v1/vaults/{id}/invites/{invite_id}`
- **Auth:** Bearer Token (Owner or Administrator)
- **Response:** `204 No Content`

### Accept Invitation
- **Path:** `POST /api/v1/invites/accept`
- **Auth:** Bearer Token (Authenticated user)
- **Request Body:**
```json
{
  "invite_token": "a1b2c3d4e5f6..."
}
```
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "role": "editor"
}
```
- **Errors:**
  - `404 Not Found` (`INVITE_NOT_FOUND`) if token hash does not match.
  - `409 Conflict` (`INVITE_ALREADY_ACCEPTED`) if token was already used.
  - `403 Forbidden` (`INVITE_REVOKED`) if invitation was revoked.
  - `410 Gone` (`INVITE_EXPIRED`) if invitation has expired.

### Publish Recipient-Wrapped Key Envelopes
- **Path:** `POST /api/v1/vaults/{id}/keys/envelopes`
- **Auth:** Bearer Token + `X-Device-Id` header (Editor, Administrator, Owner)
- **Request Body:**
```json
{
  "epoch": 1,
  "envelopes": [
    {
      "recipient_device_id": "019abcde-...",
      "wrapped_dek": "base64-ciphertext-of-wrapped-dek",
      "key_agreement_ephemeral_pk": "optional-ephemeral-pk"
    }
  ]
}
```
- **Response:** `201 Created`
```json
{
  "published": 1
}
```

### Fetch Recipient-Wrapped Key Envelopes
- **Path:** `GET /api/v1/vaults/{id}/keys/envelopes?epoch=1`
- **Auth:** Bearer Token + `X-Device-Id` header (Any vault member)
- **Security Guarantee:** Devices can only fetch key envelopes wrapped specifically for their own registered `device_id`.
- **Response:** `200 OK`
```json
{
  "envelopes": [
    {
      "vault_id": "019abcde-...",
      "epoch": 1,
      "recipient_device_id": "019abcde-...",
      "sender_device_id": "019abcde-...",
      "wrapped_dek": "base64-ciphertext-of-wrapped-dek",
      "key_agreement_ephemeral_pk": "optional-ephemeral-pk",
      "created_at": 1700000000
    }
  ]
}
```

---

## 5. Telemetry, Observability & Rate Limiting

### Prometheus Metrics
- **Path:** `GET /metrics`
- **Auth:** None (Operator/Scraper endpoint)
- **Content-Type:** `text/plain; version=0.0.4; charset=utf-8`
- **Configuration:** Enabled when `metrics_enabled = true` (`SHELLUMI_SERVER_METRICS_ENABLED=true`). Returns `404 Not Found` if disabled.
- **Label Cardinality Guarantee:** Metric labels record only HTTP method, normalized route template (e.g. `/api/v1/vaults/:id/commits`), and status code. High-cardinality values (UUIDs, user IDs, device IDs) are strictly excluded.
- **Example Exposition:**
```prometheus
# HELP shellumi_http_requests_total Total number of HTTP requests processed.
# TYPE shellumi_http_requests_total counter
shellumi_http_requests_total{method="GET",path="/health/live",status="200"} 42
shellumi_http_requests_total{method="POST",path="/api/v1/vaults/:id/commits",status="200"} 15

# HELP shellumi_http_request_duration_seconds_total Total duration of HTTP requests in seconds.
# TYPE shellumi_http_request_duration_seconds_total counter
shellumi_http_request_duration_seconds_total{method="GET",path="/health/live"} 0.084120

# HELP shellumi_rate_limit_exceeded_total Total number of rate-limited requests rejected with HTTP 429.
# TYPE shellumi_rate_limit_exceeded_total counter
shellumi_rate_limit_exceeded_total{category="auth_login"} 3

# HELP shellumi_active_sessions_total Current number of active authenticated user sessions.
# TYPE shellumi_active_sessions_total gauge
shellumi_active_sessions_total 5
```

### Rate Limiting & Abuse Prevention
Sensitive endpoints are protected by in-memory sliding-window rate limiters:
- **Protected Routes:**
  - `POST /api/v1/auth/login` (brute-force password guessing)
  - `POST /api/v1/bootstrap` (bootstrap replay/spamming)
  - `POST /api/v1/invites/accept` (invitation token guessing)
- **Default Limit:** 10 requests per minute per client IP (configurable via `SHELLUMI_SERVER_RATE_LIMIT_PER_MINUTE`).
- **HTTP 429 Response:**
  - Header: `Retry-After: <seconds>`
  - Body:
```json
{
  "error_code": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please wait 45 seconds before retrying.",
  "request_id": "019abcde-..."
}
```

---

## 6. Live Terminal Collaboration (Milestone M5)

> **Security Invariant:** Zero Server Plaintext. All terminal output and input frames are client-encrypted with ephemeral E2EE session keys. The server acts purely as an authenticated signaling and ciphertext frame relay and never holds session keys or SSH credentials.

### Feature Gating
- Disabled by default (`SHELLUMI_SERVER_COLLAB_ENABLED=false`).
- When disabled, all collaboration endpoints reject with HTTP `403 Forbidden` (`COLLAB_DISABLED`).
- When enabled, `GET /api/v1/capabilities` includes `"terminal_collab_v1"` in `supported_features`.

### Create Collaboration Session
- **Path:** `POST /api/v1/collab/sessions`
- **Auth:** Bearer Token + `X-Device-Id: <uuid>`
- **Request Body:**
```json
{
  "title": "Pair Debugging Session",
  "mode": "controllable",
  "ttl_secs": 7200
}
```
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-1234-7000-8000-000000000001",
  "host_user_id": "019abcde-0000-7000-8000-000000000001",
  "host_device_id": "019abcde-0000-7000-8000-000000000002",
  "title": "Pair Debugging Session",
  "mode": "controllable",
  "active_writer_user_id": null,
  "active_writer_device_id": null,
  "lease_token": 1,
  "lease_expires_at": null,
  "expires_at": 1700007200,
  "terminated_at": null,
  "created_at": 1700000000
}
```

### List Active Sessions
- **Path:** `GET /api/v1/collab/sessions`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
{
  "sessions": [
    {
      "session_id": "019abcde-...",
      "host_user_id": "019abcde-...",
      "host_device_id": "019abcde-...",
      "title": "Pair Debugging Session",
      "mode": "controllable",
      "active_writer_user_id": null,
      "active_writer_device_id": null,
      "lease_token": 1,
      "lease_expires_at": null,
      "expires_at": 1700007200,
      "terminated_at": null,
      "created_at": 1700000000
    }
  ]
}
```

### Get Session Details
- **Path:** `GET /api/v1/collab/sessions/:id`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`

### Enroll Participant
- **Path:** `POST /api/v1/collab/sessions/:id/participants`
- **Auth:** Bearer Token (Host only)
- **Request Body:**
```json
{
  "user_id": "019abcde-...",
  "device_id": "019abcde-...",
  "role": "viewer"
}
```
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-...",
  "user_id": "019abcde-...",
  "device_id": "019abcde-...",
  "role": "viewer",
  "joined_at": 1700000100,
  "revoked_at": null
}
```

### List Participants
- **Path:** `GET /api/v1/collab/sessions/:id/participants`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`

### Grant Write Control (Fencing Token)
- **Path:** `POST /api/v1/collab/sessions/:id/control/grant`
- **Auth:** Bearer Token (Host only)
- **Description:** Transactionally advances the monotonic `lease_token` and designates the active writer.
- **Request Body:**
```json
{
  "target_user_id": "019abcde-...",
  "target_device_id": "019abcde-...",
  "ttl_secs": 300
}
```
- **Response:** `200 OK` (Updated `CollabSessionResponse` with advanced `lease_token`)

### Revoke Write Control (Emergency Revoke)
- **Path:** `POST /api/v1/collab/sessions/:id/control/revoke`
- **Auth:** Bearer Token (Host only)
- **Description:** Instantly revokes write control back to host and advances `lease_token`. Former writer input frames are immediately rejected.
- **Response:** `200 OK`

### Emergency Terminate Session
- **Path:** `POST /api/v1/collab/sessions/:id/terminate`
- **Auth:** Bearer Token (Host only)
- **Description:** Immediately terminates the session and closes active subscriber streams. Subsequent frame submissions return `410 Gone`.
- **Response:** `200 OK`

### Submit Encrypted Frame
- **Path:** `POST /api/v1/collab/sessions/:id/frames`
- **Auth:** Bearer Token + `X-Device-Id: <uuid>`
- **Request Body:**
```json
{
  "frame_type": "input",
  "lease_token": 2,
  "encrypted_envelope": "base64_encoded_client_ciphertext_envelope"
}
```
- **Fencing Rules:**
  - `output`: Host only.
  - `input`: Controllable sessions only; active writer only; `lease_token` must strictly match active session token (otherwise `409 STALE_LEASE_TOKEN`).
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-...",
  "sequence": 3,
  "frame_type": "input",
  "sender_user_id": "019abcde-...",
  "sender_device_id": "019abcde-...",
  "lease_token": 2,
  "encrypted_envelope": "base64_encoded_client_ciphertext_envelope",
  "created_at": 1700000200
}
```

### Cursor-Based Frame Polling
- **Path:** `GET /api/v1/collab/sessions/:id/poll?since_sequence=0&limit=50`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`
```json
{
  "frames": [
    {
      "session_id": "019abcde-...",
      "sequence": 1,
      "frame_type": "output",
      "sender_user_id": "019abcde-...",
      "sender_device_id": "019abcde-...",
      "lease_token": null,
      "encrypted_envelope": "...",
      "created_at": 1700000050
    }
  ],
  "latest_sequence": 1
}
```

### Server-Sent Events Real-Time Streaming
- **Path:** `GET /api/v1/collab/sessions/:id/events`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Content-Type:** `text/event-stream`
- **Description:** Delivers live encrypted frames to subscribers as Server-Sent Events. Disconnects immediately upon session termination or participant revocation.



### Rotate Key Epoch
- **Path:** `POST /api/v1/vaults/{id}/keys/epochs`
- **Auth:** Bearer Token + `X-Device-Id` header (Owner or Administrator)
- **Request Body:**
```json
{
  "new_epoch": 2,
  "envelopes": [
    {
      "recipient_device_id": "019abcde-...",
      "wrapped_dek": "new-wrapped-dek-for-epoch-2"
    }
  ]
}
```
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "active_key_epoch": 2,
  "enrolled_envelopes": 1
}
```
- **Errors:**
  - `409 Conflict` (`STALE_KEY_EPOCH`) if `new_epoch <= active_key_epoch`.

### Cryptographic Audit Log
- **Path:** `GET /api/v1/vaults/{id}/audit?limit=50&offset=0`
- **Auth:** Bearer Token (Owner or Administrator)
- **Response:** `200 OK`
```json
{
  "vault_id": "019abcde-...",
  "events": [
    {
      "id": 1,
      "vault_id": "019abcde-...",
      "actor_user_id": "019abcde-...",
      "actor_device_id": "019abcde-...",
      "action": "member.add_or_update",
      "target_type": "user",
      "target_id": "019abcde-...",
      "details": "role=editor",
      "predecessor_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "event_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "created_at": 1700000000
    }
  ]
}
```

---

## 5. Telemetry, Observability & Rate Limiting

### Prometheus Metrics
- **Path:** `GET /metrics`
- **Auth:** None (Operator/Scraper endpoint)
- **Content-Type:** `text/plain; version=0.0.4; charset=utf-8`
- **Configuration:** Enabled when `metrics_enabled = true` (`SHELLUMI_SERVER_METRICS_ENABLED=true`). Returns `404 Not Found` if disabled.
- **Label Cardinality Guarantee:** Metric labels record only HTTP method, normalized route template (e.g. `/api/v1/vaults/:id/commits`), and status code. High-cardinality values (UUIDs, user IDs, device IDs) are strictly excluded.
- **Example Exposition:**
```prometheus
# HELP shellumi_http_requests_total Total number of HTTP requests processed.
# TYPE shellumi_http_requests_total counter
shellumi_http_requests_total{method="GET",path="/health/live",status="200"} 42
shellumi_http_requests_total{method="POST",path="/api/v1/vaults/:id/commits",status="200"} 15

# HELP shellumi_http_request_duration_seconds_total Total duration of HTTP requests in seconds.
# TYPE shellumi_http_request_duration_seconds_total counter
shellumi_http_request_duration_seconds_total{method="GET",path="/health/live"} 0.084120

# HELP shellumi_rate_limit_exceeded_total Total number of rate-limited requests rejected with HTTP 429.
# TYPE shellumi_rate_limit_exceeded_total counter
shellumi_rate_limit_exceeded_total{category="auth_login"} 3

# HELP shellumi_active_sessions_total Current number of active authenticated user sessions.
# TYPE shellumi_active_sessions_total gauge
shellumi_active_sessions_total 5
```

### Rate Limiting & Abuse Prevention
Sensitive endpoints are protected by in-memory sliding-window rate limiters:
- **Protected Routes:**
  - `POST /api/v1/auth/login` (brute-force password guessing)
  - `POST /api/v1/bootstrap` (bootstrap replay/spamming)
  - `POST /api/v1/invites/accept` (invitation token guessing)
- **Default Limit:** 10 requests per minute per client IP (configurable via `SHELLUMI_SERVER_RATE_LIMIT_PER_MINUTE`).
- **HTTP 429 Response:**
  - Header: `Retry-After: <seconds>`
  - Body:
```json
{
  "error_code": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please wait 45 seconds before retrying.",
  "request_id": "019abcde-..."
}
```

---

## 6. Live Terminal Collaboration (Milestone M5)

> **Security Invariant:** Zero Server Plaintext. All terminal output and input frames are client-encrypted with ephemeral E2EE session keys. The server acts purely as an authenticated signaling and ciphertext frame relay and never holds session keys or SSH credentials.

### Feature Gating
- Disabled by default (`SHELLUMI_SERVER_COLLAB_ENABLED=false`).
- When disabled, all collaboration endpoints reject with HTTP `403 Forbidden` (`COLLAB_DISABLED`).
- When enabled, `GET /api/v1/capabilities` includes `"terminal_collab_v1"` in `supported_features`.

### Create Collaboration Session
- **Path:** `POST /api/v1/collab/sessions`
- **Auth:** Bearer Token + `X-Device-Id: <uuid>`
- **Request Body:**
```json
{
  "title": "Pair Debugging Session",
  "mode": "controllable",
  "ttl_secs": 7200
}
```
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-1234-7000-8000-000000000001",
  "host_user_id": "019abcde-0000-7000-8000-000000000001",
  "host_device_id": "019abcde-0000-7000-8000-000000000002",
  "title": "Pair Debugging Session",
  "mode": "controllable",
  "active_writer_user_id": null,
  "active_writer_device_id": null,
  "lease_token": 1,
  "lease_expires_at": null,
  "expires_at": 1700007200,
  "terminated_at": null,
  "created_at": 1700000000
}
```

### List Active Sessions
- **Path:** `GET /api/v1/collab/sessions`
- **Auth:** Bearer Token
- **Response:** `200 OK`
```json
{
  "sessions": [
    {
      "session_id": "019abcde-...",
      "host_user_id": "019abcde-...",
      "host_device_id": "019abcde-...",
      "title": "Pair Debugging Session",
      "mode": "controllable",
      "active_writer_user_id": null,
      "active_writer_device_id": null,
      "lease_token": 1,
      "lease_expires_at": null,
      "expires_at": 1700007200,
      "terminated_at": null,
      "created_at": 1700000000
    }
  ]
}
```

### Get Session Details
- **Path:** `GET /api/v1/collab/sessions/:id`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`

### Enroll Participant
- **Path:** `POST /api/v1/collab/sessions/:id/participants`
- **Auth:** Bearer Token (Host only)
- **Request Body:**
```json
{
  "user_id": "019abcde-...",
  "device_id": "019abcde-...",
  "role": "viewer"
}
```
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-...",
  "user_id": "019abcde-...",
  "device_id": "019abcde-...",
  "role": "viewer",
  "joined_at": 1700000100,
  "revoked_at": null
}
```

### List Participants
- **Path:** `GET /api/v1/collab/sessions/:id/participants`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`

### Grant Write Control (Fencing Token)
- **Path:** `POST /api/v1/collab/sessions/:id/control/grant`
- **Auth:** Bearer Token (Host only)
- **Description:** Transactionally advances the monotonic `lease_token` and designates the active writer.
- **Request Body:**
```json
{
  "target_user_id": "019abcde-...",
  "target_device_id": "019abcde-...",
  "ttl_secs": 300
}
```
- **Response:** `200 OK` (Updated `CollabSessionResponse` with advanced `lease_token`)

### Revoke Write Control (Emergency Revoke)
- **Path:** `POST /api/v1/collab/sessions/:id/control/revoke`
- **Auth:** Bearer Token (Host only)
- **Description:** Instantly revokes write control back to host and advances `lease_token`. Former writer input frames are immediately rejected.
- **Response:** `200 OK`

### Emergency Terminate Session
- **Path:** `POST /api/v1/collab/sessions/:id/terminate`
- **Auth:** Bearer Token (Host only)
- **Description:** Immediately terminates the session and closes active subscriber streams. Subsequent frame submissions return `410 Gone`.
- **Response:** `200 OK`

### Submit Encrypted Frame
- **Path:** `POST /api/v1/collab/sessions/:id/frames`
- **Auth:** Bearer Token + `X-Device-Id: <uuid>`
- **Request Body:**
```json
{
  "frame_type": "input",
  "lease_token": 2,
  "encrypted_envelope": "base64_encoded_client_ciphertext_envelope"
}
```
- **Fencing Rules:**
  - `output`: Host only.
  - `input`: Controllable sessions only; active writer only; `lease_token` must strictly match active session token (otherwise `409 STALE_LEASE_TOKEN`).
- **Response:** `201 Created`
```json
{
  "session_id": "019abcde-...",
  "sequence": 3,
  "frame_type": "input",
  "sender_user_id": "019abcde-...",
  "sender_device_id": "019abcde-...",
  "lease_token": 2,
  "encrypted_envelope": "base64_encoded_client_ciphertext_envelope",
  "created_at": 1700000200
}
```

### Cursor-Based Frame Polling
- **Path:** `GET /api/v1/collab/sessions/:id/poll?since_sequence=0&limit=50`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Response:** `200 OK`
```json
{
  "frames": [
    {
      "session_id": "019abcde-...",
      "sequence": 1,
      "frame_type": "output",
      "sender_user_id": "019abcde-...",
      "sender_device_id": "019abcde-...",
      "lease_token": null,
      "encrypted_envelope": "...",
      "created_at": 1700000050
    }
  ],
  "latest_sequence": 1
}
```

### Server-Sent Events Real-Time Streaming
- **Path:** `GET /api/v1/collab/sessions/:id/events`
- **Auth:** Bearer Token (Host or Enrolled Participant)
- **Content-Type:** `text/event-stream`
- **Description:** Delivers live encrypted frames to subscribers as Server-Sent Events. Disconnects immediately upon session termination or participant revocation.





### Real-Time Event Stream WebSocket (`/api/v1/events/ws`)

`GET /api/v1/events/ws` provides canonical bidirectional real-time notifications per `SHELLUMI_PROTOCOL_V1.md` §7.

**Headers required for upgrade:**
- `Authorization: Bearer <access_token>`
- `X-Device-Id: <device_id>`

The server authenticates the token, verifies the active session binding, and checks that the device exists and is active. Unauthenticated or revoked sessions are rejected with `401 Unauthorized`. Heartbeat pings are transmitted by the server every 30 seconds.

**Client-to-Server Messages (`action` tag):**
- **Subscribe:**
  ```json
  {
    "action": "subscribe",
    "request_id": "req-1",
    "vault_ids": ["019abcde-0001-7000-8000-000000000001"]
  }
  ```
- **Unsubscribe:**
  ```json
  {
    "action": "unsubscribe",
    "request_id": "req-2",
    "vault_ids": ["019abcde-0001-7000-8000-000000000001"]
  }
  ```
- **Ping:**
  ```json
  {
    "action": "ping"
  }
  ```

**Server-to-Client Messages (`event` tag):**
- **Subscribed Confirmation:**
  ```json
  {
    "event": "subscribed",
    "request_id": "req-1",
    "vaults": [
      { "vault_id": "019abcde-0001-7000-8000-000000000001", "latest_sequence": 42 }
    ]
  }
  ```
- **Vault Changed Notification:**
  ```json
  {
    "event": "vault.changed",
    "vault_id": "019abcde-0001-7000-8000-000000000001",
    "latest_sequence": 43,
    "notification_id": "019abcde-0002-7000-8000-000000000002"
  }
  ```
- **Key Epoch Rotated Notification:**
  ```json
  {
    "event": "vault.key_rotated",
    "vault_id": "019abcde-0001-7000-8000-000000000001",
    "epoch": 2,
    "notification_id": "019abcde-0003-7000-8000-000000000003"
  }
  ```
- **Vault Access Revoked Notification:**
  ```json
  {
    "event": "vault.access_revoked",
    "vault_id": "019abcde-0001-7000-8000-000000000001",
    "notification_id": "019abcde-0004-7000-8000-000000000004"
  }
  ```
- **Pong:**
  ```json
  {
    "event": "pong"
  }
  ```
- **Error:**
  ```json
  {
    "event": "error",
    "code": "SUBSCRIPTION_DENIED",
    "message": "User is not an active member of vault 019abcde-0001-7000-8000-000000000001",
    "request_id": "req-1"
  }
  ```

### Device Enrollment Challenge Nonce

- **Path:** `POST /api/v1/devices/challenge`
- **Auth:** Public
- **Description:** Issues a single-use 32-byte hex challenge nonce with 5-minute expiry for proof-of-possession device enrollment.
- **Response:** `200 OK`
  ```json
  {
    "challenge": "a1b2c3d4e5f6...",
    "expires_at": 1731300300
  }
  ```

### Recipient Device Discovery

- **Path:** `GET /api/v1/vaults/:id/recipient-devices`
- **Auth:** Bearer Token (Any active member of the vault)
- **Description:** Returns active member devices capable of receiving wrapped DEKs, with their X25519 agreement keys and SHA-256 fingerprints.
- **Response:** `200 OK`
  ```json
  {
    "vault_id": "019abcde-0001-7000-8000-000000000001",
    "devices": [
      {
        "device_id": "019abcde-0002-7000-8000-000000000002",
        "user_id": "019abcde-0003-7000-8000-000000000003",
        "device_name": "Workstation-01",
        "agreement_public_key": "x25519-public-key-base64",
        "key_fingerprint": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      }
    ]
  }
  ```

### Sync notification long poll (Advisory fallback)

`GET /api/v1/sync/poll` accepts the same bearer and `X-Device-Id` headers as
the WebSocket endpoint. It returns one `vault_changed` or `vault_deleted` JSON
hint with 200, 204 after 20 seconds without an authorized hint, 401 if the
session or device is invalid, 429 when the shared connection limit is reached,
and 409 with `RESYNC_REQUIRED` if its broadcast receiver falls behind. Hints are
volatile and polling has gaps. Deletion hints are delivered only to retained vault members or explicitly revoked members; unrelated users do not receive vault IDs. Reconcile through REST before beginning or
resuming polling and after every 204, disconnect, error, or overflow.

Historical snapshots are not available: `GET /api/v1/vaults/{id}/snapshots/{revision}` accepts only the current watermark; older and future revisions return 422. Use the latest snapshot and resume from its watermark.

Each authenticated WebSocket is scoped to one independent server and permits up to 128 vault subscriptions. A subscribe request containing any inaccessible vault is rejected without adding any of its vaults. Envelope publication produces a `vault.changed` hint; `vault.key_rotated` indicates actual epoch rotation. Hints require REST reconciliation.

A device-bound session rejects a request when its token, stored session and device header specify conflicting devices. Unbound bootstrap sessions can enroll devices.

`CURSOR_EXPIRED` (410) is returned for a cursor ahead of the watermark or when the next expected change sequence is unavailable. Automatic feed retention pruning is not implemented; clients recover by taking a latest snapshot and resuming from its watermark.

An idempotency key is bound to the originating device as well as the mutation payload. An exact retry from that device returns the saved acknowledgement only while the device remains active and its user has write access to the vault; reusing the key from another device returns 409.
