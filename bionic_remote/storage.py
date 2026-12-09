"""SQLite persistence, RBAC user management, ACLs, and encrypted RDP vault storage."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLogger
from .config import (
    ALLOWED_ROLES,
    DEFAULT_IDLE_LOCK_MINUTES,
    LOCKOUT_SECONDS,
    MAX_FAILED_LOGINS,
    enforce_private_file_perms,
    get_data_dir,
    validate_app_username,
    validate_port,
    validate_private_target,
    validate_rdp_username,
)
from .security import (
    EncryptedBlob,
    SecurityError,
    VaultCrypto,
    hash_password,
    validate_password_strength,
    verify_password,
)


_DUMMY_PASSWORD_HASH = hash_password("Dummy!ConstantTimeCheck2026")


class AuthorizationError(SecurityError):
    """Raised when an operator lacks permission for an action or target device."""


class AuthenticationError(SecurityError):
    """Raised on invalid credentials, inactive accounts, or lockout."""


@dataclass(frozen=True)
class AppUser:
    id: int
    username: str
    role: str
    is_active: bool
    failed_attempts: int
    locked_until: int
    created_at: str


@dataclass(frozen=True)
class RDPProfile:
    id: int
    name: str
    host: str
    port: int
    rdp_username: str
    domain: str
    resolution: str
    color_depth: int
    has_password: bool
    created_by: str
    updated_at: str


@dataclass(frozen=True)
class ACLRule:
    username: str
    host: str
    granted_by: str
    created_at: str


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class VaultStorage:
    """Thread-safe SQLite repository with RBAC, device ACLs, and envelope encryption."""

    def __init__(
        self,
        db_path: Path | None = None,
        audit: AuditLogger | None = None,
        crypto: VaultCrypto | None = None,
    ) -> None:
        self.db_path = db_path or (get_data_dir() / "bionic_remote.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit = audit or AuditLogger(self.db_path.parent / "audit.log")
        self.crypto = crypto or VaultCrypto()
        self._lock = threading.RLock()
        self._cleanup_stale_sidecars()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        enforce_private_file_perms(self.db_path)
        self._init_schema()

    def _cleanup_stale_sidecars(self) -> None:
        """Remove orphaned WAL/SHM sidecars if the main DB is missing or empty."""
        db_missing_or_empty = (not self.db_path.exists()) or (self.db_path.stat().st_size == 0)
        if db_missing_or_empty:
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = Path(f"{self.db_path}{suffix}")
                if sidecar.exists():
                    sidecar.unlink()
            if self.db_path.exists() and self.db_path.stat().st_size == 0:
                self.db_path.unlink()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA foreign_keys = ON;")
            # Use standard rollback journal instead of WAL so Kali Live/overlayfs
            # and partial .db resets never hit orphaned -wal/-shm disk I/O errors.
            cur.execute("PRAGMA journal_mode = DELETE;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'operator')),
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until INTEGER NOT NULL DEFAULT 0,
                    wrapped_vmk_nonce TEXT NOT NULL,
                    wrapped_vmk_ct TEXT NOT NULL,
                    wrapped_vmk_salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rdp_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 3389,
                    rdp_username TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    enc_pass_nonce TEXT NOT NULL DEFAULT '',
                    enc_pass_ct TEXT NOT NULL DEFAULT '',
                    resolution TEXT NOT NULL DEFAULT '1280x800',
                    color_depth INTEGER NOT NULL DEFAULT 24,
                    created_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_device_acl (
                    user_id INTEGER NOT NULL,
                    host TEXT NOT NULL,
                    granted_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, host),
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            cur.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                ("idle_lock_minutes", str(DEFAULT_IDLE_LOCK_MINUTES)),
            )
            self._conn.commit()
        enforce_private_file_perms(self.db_path)

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, actor: AppUser, key: str, value: str) -> None:
        self._require_admin(actor)
        with self._lock:
            self._conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._conn.commit()
        self.audit.log(actor=actor.username, action="SETTING_UPDATE", target=key, outcome="OK")

    # ------------------------------------------------------------------
    # Users & Authentication
    # ------------------------------------------------------------------
    def has_any_users(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) > 0

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> AppUser:
        return AppUser(
            id=int(row["id"]),
            username=str(row["username"]),
            role=str(row["role"]),
            is_active=bool(row["is_active"]),
            failed_attempts=int(row["failed_attempts"]),
            locked_until=int(row["locked_until"]),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _require_admin(actor: AppUser) -> None:
        if not actor.is_active or actor.role != "admin":
            raise AuthorizationError("Administrator role is required for this action.")

    def bootstrap_admin(self, username: str, password: str) -> tuple[AppUser, bytes]:
        username = validate_app_username(username)
        ok, msg = validate_password_strength(password, username)
        if not ok:
            raise AuthenticationError(msg)

        with self._lock:
            if self.has_any_users():
                raise AuthorizationError("Initial admin account already exists.")

            vmk = self.crypto.generate_master_key()
            wrapped = self.crypto.wrap_master_key(vmk, password, username)
            pwd_hash = hash_password(password)
            now = _utc_now()
            self._conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, is_active,
                    wrapped_vmk_nonce, wrapped_vmk_ct, wrapped_vmk_salt, created_at
                ) VALUES (?, ?, 'admin', 1, ?, ?, ?, ?)
                """,
                (
                    username,
                    pwd_hash,
                    wrapped.nonce_b64,
                    wrapped.ciphertext_b64,
                    wrapped.salt_b64,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            user = self._row_to_user(row)

        self.audit.log(actor=username, action="ADMIN_BOOTSTRAP", target=username, outcome="OK")
        return user, vmk

    def authenticate(self, username: str, password: str) -> tuple[AppUser, bytes]:
        cleaned = username.strip()
        now_ts = int(time.time())
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (cleaned,)).fetchone()
            if row is None:
                # Constant-time dummy work to avoid timing user enumeration
                verify_password(password, _DUMMY_PASSWORD_HASH)
                self.audit.log(actor=cleaned or "unknown", action="AUTH_FAIL", outcome="INVALID_USER")
                raise AuthenticationError("Invalid username or password.")

            if not bool(row["is_active"]):
                self.audit.log(actor=cleaned, action="AUTH_FAIL", outcome="DISABLED")
                raise AuthenticationError("This account has been disabled by an administrator.")

            locked_until = int(row["locked_until"])
            if locked_until > now_ts:
                remaining = locked_until - now_ts
                self.audit.log(actor=cleaned, action="AUTH_LOCKED", outcome=f"WAIT_{remaining}S")
                raise AuthenticationError(
                    f"Account temporarily locked after failed attempts. Retry in {remaining}s."
                )

            if not verify_password(password, str(row["password_hash"])):
                failed = int(row["failed_attempts"]) + 1
                new_lock = now_ts + LOCKOUT_SECONDS if failed >= MAX_FAILED_LOGINS else 0
                new_failed = 0 if failed >= MAX_FAILED_LOGINS else failed
                self._conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (new_failed, new_lock, int(row["id"])),
                )
                self._conn.commit()
                self.audit.log(
                    actor=cleaned,
                    action="AUTH_FAIL",
                    outcome="LOCKED" if new_lock else "BAD_PASSWORD",
                    details={"attempts": failed},
                )
                if new_lock:
                    raise AuthenticationError(
                        f"Too many failed logins. Account locked for {LOCKOUT_SECONDS}s."
                    )
                raise AuthenticationError("Invalid username or password.")

            canonical_username = str(row["username"])
            blob = EncryptedBlob(
                nonce_b64=str(row["wrapped_vmk_nonce"]),
                ciphertext_b64=str(row["wrapped_vmk_ct"]),
                salt_b64=str(row["wrapped_vmk_salt"]),
            )
            vmk = self.crypto.unwrap_master_key(blob, password, canonical_username)

            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (int(row["id"]),),
            )
            self._conn.commit()
            user = self._row_to_user(
                self._conn.execute("SELECT * FROM users WHERE id = ?", (int(row["id"]),)).fetchone()
            )

        self.audit.log(actor=user.username, action="AUTH_LOGIN", outcome="OK", details={"role": user.role})
        return user, vmk

    def list_users(self, actor: AppUser) -> list[AppUser]:
        self._require_admin(actor)
        with self._lock:
            rows = self._conn.execute("SELECT * FROM users ORDER BY username ASC").fetchall()
            return [self._row_to_user(r) for r in rows]

    def create_user(
        self,
        actor: AppUser,
        actor_vmk: bytes,
        username: str,
        password: str,
        role: str = "operator",
    ) -> AppUser:
        self._require_admin(actor)
        username = validate_app_username(username)
        if role not in ALLOWED_ROLES:
            raise ValueError(f"Role must be one of {ALLOWED_ROLES}")
        ok, msg = validate_password_strength(password, username)
        if not ok:
            raise AuthenticationError(msg)

        wrapped = self.crypto.wrap_master_key(actor_vmk, password, username)
        pwd_hash = hash_password(password)
        now = _utc_now()
        with self._lock:
            existing = self._conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                raise ValueError(f"User '{username}' already exists.")
            self._conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, is_active,
                    wrapped_vmk_nonce, wrapped_vmk_ct, wrapped_vmk_salt, created_at
                ) VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    username,
                    pwd_hash,
                    role,
                    wrapped.nonce_b64,
                    wrapped.ciphertext_b64,
                    wrapped.salt_b64,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            user = self._row_to_user(row)

        self.audit.log(
            actor=actor.username,
            action="USER_CREATE",
            target=username,
            outcome="OK",
            details={"role": role},
        )
        return user

    def reset_user_password(
        self,
        actor: AppUser,
        actor_vmk: bytes,
        target_username: str,
        new_password: str,
    ) -> None:
        if actor.role != "admin" and actor.username.lower() != target_username.lower():
            raise AuthorizationError("Only administrators can reset another user's password.")
        if not actor.is_active:
            raise AuthorizationError("Account is disabled.")

        ok, msg = validate_password_strength(new_password, target_username)
        if not ok:
            raise AuthenticationError(msg)

        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (target_username,)).fetchone()
            if row is None:
                raise ValueError(f"User '{target_username}' not found.")
            canonical = str(row["username"])
            wrapped = self.crypto.wrap_master_key(actor_vmk, new_password, canonical)
            pwd_hash = hash_password(new_password)
            self._conn.execute(
                """
                UPDATE users
                SET password_hash = ?, failed_attempts = 0, locked_until = 0,
                    wrapped_vmk_nonce = ?, wrapped_vmk_ct = ?, wrapped_vmk_salt = ?
                WHERE id = ?
                """,
                (
                    pwd_hash,
                    wrapped.nonce_b64,
                    wrapped.ciphertext_b64,
                    wrapped.salt_b64,
                    int(row["id"]),
                ),
            )
            self._conn.commit()

        self.audit.log(actor=actor.username, action="USER_PASSWORD_RESET", target=target_username, outcome="OK")

    def set_user_active(self, actor: AppUser, target_username: str, is_active: bool) -> None:
        self._require_admin(actor)
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (target_username,)).fetchone()
            if row is None:
                raise ValueError(f"User '{target_username}' not found.")
            if str(row["username"]).lower() == actor.username.lower() and not is_active:
                raise AuthorizationError("You cannot disable your own active administrator account.")
            if not is_active and str(row["role"]) == "admin":
                cnt = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()["cnt"]
                if int(cnt) <= 1:
                    raise AuthorizationError("At least one active administrator account must remain.")
            self._conn.execute(
                "UPDATE users SET is_active = ? WHERE id = ?",
                (1 if is_active else 0, int(row["id"])),
            )
            self._conn.commit()
        self.audit.log(
            actor=actor.username,
            action="USER_STATUS_CHANGE",
            target=target_username,
            outcome="ACTIVE" if is_active else "DISABLED",
        )

    def set_user_role(self, actor: AppUser, target_username: str, role: str) -> None:
        self._require_admin(actor)
        if role not in ALLOWED_ROLES:
            raise ValueError(f"Invalid role: {role}")
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE username = ?", (target_username,)).fetchone()
            if row is None:
                raise ValueError(f"User '{target_username}' not found.")
            if str(row["role"]) == "admin" and role != "admin":
                cnt = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()["cnt"]
                if int(cnt) <= 1:
                    raise AuthorizationError("Cannot demote the last active administrator.")
            self._conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, int(row["id"])))
            self._conn.commit()
        self.audit.log(
            actor=actor.username,
            action="USER_ROLE_CHANGE",
            target=target_username,
            outcome="OK",
            details={"role": role},
        )

    # ------------------------------------------------------------------
    # Access Control Lists (Operator -> Target Host)
    # ------------------------------------------------------------------
    def grant_device_access(self, actor: AppUser, username: str, host: str) -> None:
        self._require_admin(actor)
        clean_host = validate_private_target(host, resolve_hostname=True)
        with self._lock:
            row = self._conn.execute("SELECT id, username FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise ValueError(f"User '{username}' not found.")
            self._conn.execute(
                """
                INSERT OR IGNORE INTO user_device_acl (user_id, host, granted_by, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (int(row["id"]), clean_host, actor.username, _utc_now()),
            )
            self._conn.commit()
        self.audit.log(
            actor=actor.username,
            action="ACL_GRANT",
            target=f"{username}->{clean_host}",
            outcome="OK",
        )

    def revoke_device_access(self, actor: AppUser, username: str, host: str) -> None:
        self._require_admin(actor)
        clean_host = host.strip()
        with self._lock:
            row = self._conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise ValueError(f"User '{username}' not found.")
            self._conn.execute(
                "DELETE FROM user_device_acl WHERE user_id = ? AND host = ?",
                (int(row["id"]), clean_host),
            )
            self._conn.commit()
        self.audit.log(
            actor=actor.username,
            action="ACL_REVOKE",
            target=f"{username}->{clean_host}",
            outcome="OK",
        )

    def list_acl_rules(self, actor: AppUser) -> list[ACLRule]:
        with self._lock:
            if actor.role == "admin":
                rows = self._conn.execute(
                    """
                    SELECT u.username, a.host, a.granted_by, a.created_at
                    FROM user_device_acl a
                    JOIN users u ON u.id = a.user_id
                    ORDER BY u.username ASC, a.host ASC
                    """
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT u.username, a.host, a.granted_by, a.created_at
                    FROM user_device_acl a
                    JOIN users u ON u.id = a.user_id
                    WHERE u.id = ?
                    ORDER BY a.host ASC
                    """,
                    (actor.id,),
                ).fetchall()
            return [
                ACLRule(
                    username=str(r["username"]),
                    host=str(r["host"]),
                    granted_by=str(r["granted_by"]),
                    created_at=str(r["created_at"]),
                )
                for r in rows
            ]

    def can_access_host(self, user: AppUser, host: str) -> bool:
        if not user.is_active:
            return False
        if user.role == "admin":
            return True
        clean_host = host.strip()
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM user_device_acl WHERE user_id = ? AND host = ?",
                (user.id, clean_host),
            ).fetchone()
            return row is not None

    # ------------------------------------------------------------------
    # Encrypted RDP Profiles
    # ------------------------------------------------------------------
    @staticmethod
    def _profile_aad(name: str, host: str, port: int, rdp_username: str) -> str:
        return f"rdp-profile:{name}|{host}|{port}|{rdp_username}"

    @staticmethod
    def _row_to_profile(row: sqlite3.Row) -> RDPProfile:
        return RDPProfile(
            id=int(row["id"]),
            name=str(row["name"]),
            host=str(row["host"]),
            port=int(row["port"]),
            rdp_username=str(row["rdp_username"]),
            domain=str(row["domain"]),
            resolution=str(row["resolution"]),
            color_depth=int(row["color_depth"]),
            has_password=bool(row["enc_pass_ct"]),
            created_by=str(row["created_by"]),
            updated_at=str(row["updated_at"]),
        )

    def save_rdp_profile(
        self,
        actor: AppUser,
        vmk: bytes,
        *,
        name: str,
        host: str,
        port: int = 3389,
        rdp_username: str,
        rdp_password: str = "",
        domain: str = "",
        resolution: str = "1280x800",
        color_depth: int = 24,
    ) -> RDPProfile:
        self._require_admin(actor)
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 64:
            raise ValueError("Profile name must be 1-64 characters.")
        clean_host = validate_private_target(host, resolve_hostname=True)
        clean_port = validate_port(port)
        clean_rdp_user = validate_rdp_username(rdp_username)
        clean_domain = domain.strip()
        if clean_domain and any(c in clean_domain for c in ("\n", "\r", ";", "&", "|", "`", "$")):
            raise ValueError("Domain contains disallowed characters.")
        if color_depth not in (15, 16, 24, 32):
            raise ValueError("Color depth must be 15, 16, 24, or 32.")

        nonce_b64 = ""
        ct_b64 = ""
        if rdp_password:
            aad = self._profile_aad(clean_name, clean_host, clean_port, clean_rdp_user)
            blob = self.crypto.encrypt_secret(vmk, rdp_password, aad)
            nonce_b64 = blob.nonce_b64
            ct_b64 = blob.ciphertext_b64

        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO rdp_profiles (
                    name, host, port, rdp_username, domain,
                    enc_pass_nonce, enc_pass_ct, resolution, color_depth,
                    created_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    host = excluded.host,
                    port = excluded.port,
                    rdp_username = excluded.rdp_username,
                    domain = excluded.domain,
                    enc_pass_nonce = CASE
                        WHEN excluded.enc_pass_ct != '' THEN excluded.enc_pass_nonce
                        ELSE rdp_profiles.enc_pass_nonce
                    END,
                    enc_pass_ct = CASE
                        WHEN excluded.enc_pass_ct != '' THEN excluded.enc_pass_ct
                        ELSE rdp_profiles.enc_pass_ct
                    END,
                    resolution = excluded.resolution,
                    color_depth = excluded.color_depth,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_name,
                    clean_host,
                    clean_port,
                    clean_rdp_user,
                    clean_domain,
                    nonce_b64,
                    ct_b64,
                    resolution,
                    color_depth,
                    actor.username,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM rdp_profiles WHERE name = ?", (clean_name,)).fetchone()
            profile = self._row_to_profile(row)

        self.audit.log(
            actor=actor.username,
            action="VAULT_PROFILE_SAVE",
            target=f"{clean_name}({clean_host})",
            outcome="OK",
        )
        return profile

    def list_rdp_profiles(self, actor: AppUser) -> list[RDPProfile]:
        with self._lock:
            if actor.role == "admin":
                rows = self._conn.execute("SELECT * FROM rdp_profiles ORDER BY name ASC").fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT p.*
                    FROM rdp_profiles p
                    JOIN user_device_acl a ON a.host = p.host
                    WHERE a.user_id = ?
                    ORDER BY p.name ASC
                    """,
                    (actor.id,),
                ).fetchall()
            return [self._row_to_profile(r) for r in rows]

    def delete_rdp_profile(self, actor: AppUser, profile_id: int) -> None:
        self._require_admin(actor)
        with self._lock:
            row = self._conn.execute("SELECT name, host FROM rdp_profiles WHERE id = ?", (profile_id,)).fetchone()
            if row is None:
                raise ValueError("Profile not found.")
            self._conn.execute("DELETE FROM rdp_profiles WHERE id = ?", (profile_id,))
            self._conn.commit()
        self.audit.log(
            actor=actor.username,
            action="VAULT_PROFILE_DELETE",
            target=f"{row['name']}({row['host']})",
            outcome="OK",
        )

    def get_profile_with_secret(
        self,
        actor: AppUser,
        vmk: bytes,
        profile_id: int,
    ) -> tuple[RDPProfile, str]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM rdp_profiles WHERE id = ?", (profile_id,)).fetchone()
            if row is None:
                raise ValueError("Selected RDP profile does not exist.")
            profile = self._row_to_profile(row)

        if not self.can_access_host(actor, profile.host):
            self.audit.log(
                actor=actor.username,
                action="VAULT_ACCESS_DENIED",
                target=profile.host,
                outcome="DENIED",
            )
            raise AuthorizationError(
                f"Access denied: '{actor.username}' is not authorized to access {profile.host}."
            )

        secret = ""
        if row["enc_pass_ct"]:
            blob = EncryptedBlob(
                nonce_b64=str(row["enc_pass_nonce"]),
                ciphertext_b64=str(row["enc_pass_ct"]),
            )
            aad = self._profile_aad(profile.name, profile.host, profile.port, profile.rdp_username)
            secret = self.crypto.decrypt_secret(vmk, blob, aad)

        self.audit.log(
            actor=actor.username,
            action="VAULT_PROFILE_UNLOCK",
            target=f"{profile.name}({profile.host})",
            outcome="OK",
        )
        return profile, secret
