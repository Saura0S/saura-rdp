# Architecture & Security Internals

This document explains the internal design, database schema, cryptographic primitives, and safety controls of **BionicRemote Suite** for cybersecurity coursework and code review.

---

## 1. Data Storage & File Permissions

Runtime state lives in `~/.local/share/bionic_remote/` (overrideable with `BIONIC_REMOTE_DATA_DIR`), created with `0700` POSIX permissions (`config.py:get_data_dir()`):

- `bionic_remote.db` (`0600` POSIX mode) — SQLite database with foreign keys enabled and rollback journaling (`DELETE`).
- `audit.log` (`0600` POSIX mode) — Newline-delimited JSON audit trail.

### SQLite Schema (`bionic_remote/storage.py`)

| Table | Purpose | Key Columns |
| :--- | :--- | :--- |
| `users` | Application operators and wrapped VMKs | `id`, `username` (NOCASE UNIQUE), `password_hash`, `role` (`admin` \| `operator`), `is_active`, `failed_attempts`, `locked_until`, `wrapped_vmk_nonce`, `wrapped_vmk_ct`, `wrapped_vmk_salt`, `created_at` |
| `rdp_profiles` | Encrypted RDP connection credentials | `id`, `name` (UNIQUE), `host`, `port`, `rdp_username`, `domain`, `enc_pass_nonce`, `enc_pass_ct`, `resolution`, `color_depth`, `created_by`, `updated_at` |
| `user_device_acl` | Per-operator target IP allowlist | `user_id` (FK -> `users.id` ON DELETE CASCADE), `host`, `granted_by`, `created_at` |
| `app_settings` | Runtime security preferences | `key`, `value` (`idle_lock_minutes = 15`) |

---

## 2. Authentication & Envelope Encryption (`bionic_remote/security.py`)

### Password Hashing
- Uses Python standard library `hashlib.scrypt` (`n=16384`, `r=8`, `p=1`, `dklen=32`) with a random 16-byte `os.urandom(16)` salt per user.
- Encoded format: `scrypt$16384$8$1$<salt_b64>$<digest_b64>` (with `pbkdf2_sha256` 600,000-iteration fallback only if `hashlib.scrypt` is unavailable).
- Verified in constant time via `hmac.compare_digest`.
- Failed authentication runs dummy verification even for unknown usernames to avoid timing user enumeration, and locks accounts for `60` seconds (`LOCKOUT_SECONDS`) after `5` failed attempts (`MAX_FAILED_LOGINS`).

### Envelope Encryption Flow
Instead of deriving one static key from a file or storing plaintext passwords:

1. **Initial Setup (`bootstrap_admin`)**:
   - Generates a random 256-bit **Vault Master Key (VMK)** via `os.urandom(32)`.
   - Derives a 256-bit **Key Encryption Key (KEK)** from the admin's password and a per-user 16-byte random salt using `scrypt`.
   - Encrypts the VMK with `AES-256-GCM` (`nonce` = 12 random bytes) bound with Associated Authenticated Data `AAD = "vmk-wrap:<username>"`.
2. **User Provisioning & Password Reset**:
   - When an admin creates a user or resets a user's password while unlocked, the in-memory `VMK` is wrapped under the target user's new KEK.
3. **RDP Secret Encryption**:
   - Saved RDP passwords are encrypted using the `VMK` via `AES-256-GCM` with a fresh 12-byte random nonce and `AAD = "rdp-profile:<name>|<host>|<port>|<rdp_username>"`.
   - Binding `AAD` to the profile metadata ensures an encrypted blob cannot be relocated across hosts or usernames without failing authentication tag verification.
4. **Backend Policy**:
   - Primary backend: `CryptographyAESGCMBackend` (`python3-cryptography`).
   - Secondary fallback: `OpenSSLEncryptThenMACBackend` (`openssl` AES-256-CBC + HMAC-SHA256).
   - If neither strong backend exists, `CryptoDependencyError` is raised—the application never downgrades to unauthenticated or weak obfuscation.

---

## 3. Role-Based Access Control (RBAC) & ACLs

- **`admin`**: Full access to user management, ACL rules, encrypted RDP profiles, LAN scans, Samba `BionicShare` controls, and `rdesktop` sessions to authorized private targets.
- **`operator`**: Default-deny on remote connections. Operators can run bounded LAN discovery, view only RDP profiles whose `host` matches an entry in `user_device_acl` for their `user_id`, and launch `rdesktop` only to those granted hosts. Operators cannot view plaintext vault secrets or modify users/ACLs/Samba settings.

---

## 4. `rdesktop` Secret Isolation (`bionic_remote/rdp_manager.py`)

Passing `-p <secret>` on a Linux command line leaks credentials to local users via `ps aux` or `/proc/<pid>/cmdline`. BionicRemote avoids this:

1. `build_rdesktop_command()` validates `host`, `port`, `rdp_username`, `resolution`, `color_depth`, and `domain` strictly.
2. Encryption flags `-e` and `-E` are never emitted, preserving RDP stream encryption.
3. When a password is supplied from memory/vault, `rdesktop` receives `-p -`, and `RDPManager.connect()` writes `password + "\n"` directly to `proc.stdin`, flushes, and immediately closes `proc.stdin`.

---

## 5. Samba `BionicShare` Hardening (`remote_access.sh`)

`remote_access.sh` enforces modern SMB3 security inside `/etc/samba/smb.conf`:

- `server min protocol = SMB3` — rejects legacy SMBv1/SMBv2 negotiation.
- `server signing = mandatory` — protects against SMB session tampering.
- `smb encrypt = required` — requires AES-encrypted SMB transport.
- `map to guest = Never`, `guest ok = no`, `restrict anonymous = 2` — blocks unauthenticated shares and anonymous enumeration.
- `valid users = @bionicshare` and `directory mask = 2770` — isolates file access to the dedicated non-login Samba user/group.
- `hosts allow = 127.0.0.1 <private_lan_cidr>` + `hosts deny = 0.0.0.0/0` — restricts access at the Samba daemon layer in addition to optional UFW port `445/tcp` scoping.
