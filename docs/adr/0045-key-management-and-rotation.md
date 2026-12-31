# ADR-0045: Key management, KMS/Vault providers, and live key rotation

- **Status:** accepted, 2026-12-30
- **Feature:** FND-21 — Key management

## Context

Previously, all encrypted database secrets (`user_mfa.secret_encrypted`,
`collectors.credential_sealed`, `live_connections.credential_sealed`) were encrypted directly with
a single static Fernet key (`TRUSTGRID_MFA_ENCRYPTION_KEY`). Rotating that key required downtime or
broke stored secrets, and there was no way to keep the master Key Encryption Key (KEK) inside
HashiCorp Vault / OpenBao Transit or AWS KMS.

## Decision

1. **Envelope encryption with versioned wrapped DEKs (`0035_key_management`)**
   - Stored secrets and encrypted backups (`PLT-08`) use 256-bit random Data Encryption Keys (DEKs)
     encrypted with AES-256-GCM (`tgk:v{version}:{token}` for text; `TGENC1` header for binary).
   - DEKs are stored wrapped (never plaintext) in `encryption_keys` with `(purpose, version)`,
     `status` (`active`, `decrypt_only`, `retired`), `provider`, and `kek_ref`.
   - `KeyringBox` is drop-in compatible with `SecretBox`: it encrypts with the active DEK version
     and transparently decrypts both versioned `tgk:vN:...` tokens and legacy pre-FND-21 Fernet
     ciphertexts so existing installations upgrade with zero downtime.

2. **Pluggable KEK providers (`trustgrid.crypto.providers`)**
   - `local` (default): AES-256-GCM wrapping with `TRUSTGRID_MFA_ENCRYPTION_KEY` plus optional
     `TRUSTGRID_KMS_PREVIOUS_KEYS` for zero-downtime local KEK rotation.
   - `vault`: HashiCorp Vault / OpenBao Transit Secrets Engine (`encrypt`/`decrypt` REST API with
     `X-Vault-Token` and optional `X-Vault-Namespace`).
   - `aws_kms`: AWS KMS `Encrypt`/`Decrypt` with AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
   - Both network providers enforce `require_external_calls` (respecting `FND-11` real-data mode)
     and require HTTPS in production.

3. **Live rotation and KEK re-wrapping**
   - `KeyManager.rotate_key` (`POST /api/v1/keys/rotate` or `python -m trustgrid.crypto rotate`)
     creates a new active DEK, demotes the previous key to `decrypt_only`, re-encrypts all MFA
     secrets, collector credentials, and live-connection credentials in one transaction, and records
     `key.rotated` in the immutable audit log.
   - `KeyManager.rewrap_keys` (`POST /api/v1/keys/rewrap`) re-wraps every active/decrypt-only DEK
     under a new KEK without re-encrypting every row.
   - No API endpoint or CLI command ever exposes raw or wrapped key material.

## Consequences

- Customers can keep master keys inside Vault/OpenBao or AWS KMS and rotate DEKs online with zero
  downtime and full audit trail.
- `PLT-08` reuses the `"backups"` DEK purpose to encrypt automated database backups with the same
  key lifecycle.
