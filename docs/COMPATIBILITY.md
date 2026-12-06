# Shellumi Client / Server Compatibility Matrix & Protocol Specification

This document tracks version compatibility, cryptographic suites, data type mappings, and migration paths between Shellumi desktop/CLI clients and Shellumi Server.

---

## 1. Version Compatibility Matrix

| Wire Protocol Version | Server Release | Minimum Client Version | Supported E2EE Suites | Status |
| :---: | :---: | :---: | :---: | :---: |
| **v1** | `0.1.0` | `0.0.7-alpha` | `x25519_hkdf_aes256gcm`, `argon2id_aes256gcm_legacy` | **Experimental; client integration not verified** |

---

## 2. Advertised Capabilities & Limits (`GET /api/v1/capabilities`)

Clients query `/api/v1/capabilities` upon connecting to discover supported features and enforce payload constraints before serialization:

```json
{
  "server_instance_id": "019abcde-0001-7000-8000-000000000001",
  "server_version": "0.1.0",
  "protocol_version": 1,
  "min_protocol_version": 1,
  "supported_features": [
    "argon2id_auth_v1",
    "device_keys_v1",
    "delta_sync_v1",
    "websocket_notifications_v1",
    "team_sharing_v1",
    "vault_record_format_fence_v1",
    "terminal_collab_v1"
  ],
  "supported_e2ee_suites": [
    "aes256gcm_dek_v1",
    "hpke_x25519_hkdfsha256_aes256gcm_v1",
    "argon2id_aes256gcm_legacy"
  ],
  "websocket": {
    "endpoint": "/api/v1/events/ws",
    "heartbeat_seconds": 25
  },
  "limits": {
    "max_request_bytes": 10485760,
    "max_record_bytes": 1048576,
    "max_mutations_per_commit": 1000,
    "max_change_page": 500
  }
}
```

---

## 3. Client Entity Mapping & Wire Serialization

The table below maps Shellumi desktop client domain models (`crates/shellumi-core`) to Shellumi Server wire protocol types (`crates/shellumi-server-protocol`):

| Desktop Client Entity | Wire Representation | Wire Structure / Endpoint | Notes |
| :--- | :--- | :--- | :--- |
| `SyncVault` | `VaultResponse` | `GET /api/v1/vaults`, `POST /api/v1/vaults` | Distinguishes `personal` vs `team` vaults. |
| `SyncRecord` | `MutationItem` / `SyncChangeItem` | `POST /api/v1/vaults/{id}/commits`, `GET /api/v1/vaults/{id}/changes` | Binds `expected_revision` for CAS. Monotonic per-mutation sequences. |
| `EncryptedEnvelope` | `EncryptedEnvelope` | JSON object embedded in mutations/changes | Direct-DEK (`aes256gcm_dek_v1`) or legacy passphrase envelope. |
| `TeamRole` | `String` enum | `owner`, `admin`, `editor`, `viewer` | Enforced server-side on all endpoints. |
| `SharedVault` | `VaultResponse` (type: `team`) | `POST /api/v1/vaults` (`vault_type: "team"`) | Requires recipient-wrapped DEKs. |
| `TeamMember` | `VaultMemberResponse` | `GET /api/v1/vaults/{id}/members` | Scoped to active organization & vault. |
| `KeyEnvelope` | `KeyEnvelopeResponse` | `GET/POST /api/v1/vaults/{id}/keys/envelopes` | Wrapped DEKs targeted to recipient device X25519 public keys. |
| `RecipientDevice` | `RecipientDeviceResponse` | `GET /api/v1/vaults/{id}/recipient-devices` | Discovers active vault member devices with X25519 keys & fingerprints. |
| `CollabSession` | `CollabSessionResponse` | `/api/v1/collab/sessions` | Ephemeral live terminal sharing. |
| `CollabFrame` | `CollabFrame` | `/api/v1/collab/sessions/{id}/frames` | Encrypted keystrokes and PTY output. |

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

Member devices in a stable team vault use the separate
`stable_team_member_key_v1` capability and the
[append-only grant API](API.md#stable-team-member-device-key-grant). A client
must check for this capability, not fall back to legacy key publication,
and treat an existing different wrap as a conflict. This changes neither
Server legacy vaults nor Google Drive/local vaults.

## 4. Encrypted Envelope Specification

Ciphertext payloads are encapsulated in the canonical `EncryptedEnvelope`:

```json
{
  "format_version": 1,
  "suite": "aes256gcm_dek_v1",
  "key_epoch": 1,
  "salt": "",
  "nonce": "<base64_encoded_nonce>",
  "ciphertext": "<base64_encoded_ciphertext_and_tag>",
  "associated_data": "<canonical_aad_string>",
  "kdf_iterations": 0
}
```

### Canonical Associated Authenticated Data (AAD)
To prevent cross-vault or cross-entity ciphertext transplant attacks, the client binds canonical AAD before computing the AEAD authentication tag:
```text
AAD = "shellumi:v1:" || tenant_id || ":" || vault_id || ":" || object_id || ":" || entity_type || ":" || epoch
```

---

## 5. Storage & Provider Coexistence

Shellumi supports three strictly independent operating modes:

```text
+-------------------------------------------------------------+
|                      Shellumi Client                        |
|                                                             |
|   +-----------------------------------------------------+   |
|   |                 SyncProvider Trait                  |   |
|   +----------+------------------+-------------------+---+   |
|              |                  |                   |       |
|              v                  v                   v       |
|      +---------------+  +---------------+   +---------------+
|      |  Local-Only   |  | Google Drive  |   | Shellumi Srv  |
|      | (Offline DB)  |  | (Direct App)  |   | (Self-Hosted) |
|      +---------------+  +---------------+   +---------------+
+-------------------------------------------------------------+
```

1. **Local-Only Mode:**
   - Complete application functionality offline without accounts, servers, or cloud dependencies.
   - Credentials stored in local OS keychain or local SQLite database.
2. **Personal Google Drive Mode:**
   - Client directly accesses Google Drive's restricted `appDataFolder` using OAuth PKCE.
   - Shellumi Server does not proxy Google OAuth, access Drive files, or store Drive tokens.
3. **Self-Hosted Shellumi Server Mode:**
   - Self-hosted synchronization endpoint for personal and multi-device vaults.
   - Zero plaintext storage: only client-wrapped envelopes and encrypted payloads touch the server.

---

## 6. Legacy Client Snapshot Migration

For existing Shellumi clients upgrading from legacy AES-256-GCM PBKDF2 local/Drive backups:

1. **Safety Backup:** The client produces a timestamped, local encrypted safety snapshot before initiating server migration.
2. **Stable ID Allocation:** Legacy integer database row IDs (`i64`) are mapped to persistent, unique UUIDv4 identifiers.
3. **Device Key Enrollment:** The client generates Ed25519 signing and X25519 key-agreement pairs and registers the device with the server (`POST /api/v1/devices`).
4. **Envelope Ingestion:** Existing records are sealed into versioned `EncryptedEnvelope` structures under key epoch 1.
5. **Initial Batch Commit:** The client submits records via `POST /api/v1/vaults/{id}/commits` with `expected_revision = 0`.
6. **Integrity Verification:** The client performs a read-back check (`GET /api/v1/vaults/{id}/changes?since=0`), verifies digests and counts, and commits the active provider state. Original Google Drive data remains untouched.

The experimental `/api/v1/sync/events` WebSocket is additive and does not change
REST payloads or Google Drive synchronization. Existing clients can continue to
poll; Shellumi client WebSocket support has not been implemented or verified.

WebSocket connections require a newly issued session-bound access token; refresh or
log in again if using an older token. Existing REST endpoints continue to accept
the existing token format.

The additive `/api/v1/sync/poll` endpoint supplies volatile hints to clients without
WebSocket support; clients must reconcile via REST across polling gaps.

Revision-specific snapshots accept only the current watermark and return HTTP 422 for historical or future revisions. Clients should request the latest snapshot and resume the change feed from its watermark. This pre-release protocol v1 adjustment does not change local-only or direct Google Drive sync.

Independent server installations have separate identities, databases, users, vaults and sessions; they do not communicate. A multi-server client must isolate credentials, WebSocket connections, vault IDs, cursors and offline queues by server identity and endpoint. Client implementation has not been verified here.
