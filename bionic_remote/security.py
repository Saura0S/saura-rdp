"""Authentication hashing, password policy, and AES-256-GCM envelope encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    HAS_CRYPTOGRAPHY = True
except ImportError:
    AESGCM = None  # type: ignore
    HAS_CRYPTOGRAPHY = False


SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
PBKDF2_ITERS = 600_000


class SecurityError(Exception):
    """Base error for authentication or cryptographic failures."""


class CryptoDependencyError(SecurityError):
    """Raised when no strong AEAD/Encrypt-then-MAC cryptographic backend is available."""


def validate_password_strength(password: str, username: str = "") -> tuple[bool, str]:
    """Enforce strong local and vault passwords."""
    if not password or len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    if username and username.lower() in password.lower():
        return False, "Password must not contain the username."

    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        return (
            False,
            "Password must include at least 3 of: lowercase, uppercase, digits, special symbols.",
        )
    return True, "Password meets complexity policy."


def derive_key(secret: str, salt: bytes, length: int = 32) -> bytes:
    """Derive a symmetric key from a user password using memory-hard scrypt (or PBKDF2 fallback)."""
    secret_bytes = secret.encode("utf-8")
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(
            secret_bytes,
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=length,
        )
    return hashlib.pbkdf2_hmac("sha256", secret_bytes, salt, PBKDF2_ITERS, dklen=length)


def hash_password(password: str) -> str:
    """Hash a password with a per-user random salt using scrypt (or PBKDF2-SHA256)."""
    salt = os.urandom(16)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    if hasattr(hashlib, "scrypt"):
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=32,
        )
        digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
        return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${digest_b64}"

    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS, dklen=32)
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"pbkdf2_sha256${PBKDF2_ITERS}${salt_b64}${digest_b64}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a plaintext password against an encoded scrypt or PBKDF2 hash in constant time."""
    try:
        parts = encoded_hash.split("$")
        scheme = parts[0]
        if scheme == "scrypt" and len(parts) == 6:
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
            expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
            if not hasattr(hashlib, "scrypt"):
                return False
            actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected))
            return hmac.compare_digest(actual, expected)

        if scheme == "pbkdf2_sha256" and len(parts) == 4:
            iters = int(parts[1])
            salt = base64.urlsafe_b64decode(parts[2].encode("ascii"))
            expected = base64.urlsafe_b64decode(parts[3].encode("ascii"))
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(expected))
            return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False
    return False


class AEADCipherBackend(Protocol):
    """Interface for authenticated symmetric encryption."""

    backend_name: str

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        """Return (nonce, ciphertext_with_tag)."""

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        """Verify tag/AAD and return plaintext, or raise SecurityError."""


class CryptographyAESGCMBackend:
    """Primary AES-256-GCM authenticated encryption backed by Python cryptography."""

    backend_name = "AES-256-GCM (cryptography)"

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        if not HAS_CRYPTOGRAPHY or AESGCM is None:
            raise CryptoDependencyError("python3-cryptography is not installed.")
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        return nonce, ct

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        if not HAS_CRYPTOGRAPHY or AESGCM is None:
            raise CryptoDependencyError("python3-cryptography is not installed.")
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise SecurityError("Decryption failed: invalid key, corrupted data, or tampered AAD.") from exc


class OpenSSLEncryptThenMACBackend:
    """Secondary fallback using OpenSSL AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC."""

    backend_name = "AES-256-CBC + HMAC-SHA256 (openssl)"

    def __init__(self, openssl_bin: str) -> None:
        self._openssl = openssl_bin

    @staticmethod
    def _split_keys(master_key: bytes) -> tuple[bytes, bytes]:
        enc_key = hmac.new(master_key, b"bionic-enc-key", hashlib.sha256).digest()
        mac_key = hmac.new(master_key, b"bionic-mac-key", hashlib.sha256).digest()
        return enc_key, mac_key

    def _run_openssl(self, mode_flag: str, enc_key_hex: str, payload: bytes) -> bytes:
        # Never pass keys via CLI flags (-K); pass via anonymous pipe FD on POSIX.
        if os.name == "posix":
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, (enc_key_hex + "\n").encode("ascii"))
                os.close(w_fd)
                w_fd = -1
                proc = subprocess.run(
                    [
                        self._openssl,
                        "enc",
                        "-aes-256-cbc",
                        mode_flag,
                        "-pbkdf2",
                        "-iter",
                        "100000",
                        "-pass",
                        f"fd:{r_fd}",
                    ],
                    input=payload,
                    capture_output=True,
                    pass_fds=(r_fd,),
                    check=False,
                )
            finally:
                if w_fd != -1:
                    os.close(w_fd)
                os.close(r_fd)
        else:
            env = {"PATH": os.environ.get("PATH", ""), "BIONIC_OSSL_PASS": enc_key_hex}
            proc = subprocess.run(
                [
                    self._openssl,
                    "enc",
                    "-aes-256-cbc",
                    mode_flag,
                    "-pbkdf2",
                    "-iter",
                    "100000",
                    "-pass",
                    "env:BIONIC_OSSL_PASS",
                ],
                input=payload,
                capture_output=True,
                env=env,
                check=False,
            )
        if proc.returncode != 0:
            raise SecurityError(f"OpenSSL cipher failure: {proc.stderr.decode(errors='replace')}")
        return proc.stdout

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        enc_key, mac_key = self._split_keys(key)
        nonce = os.urandom(12)
        raw_ct = self._run_openssl("-e", enc_key.hex(), plaintext)
        tag = hmac.new(mac_key, nonce + aad + raw_ct, hashlib.sha256).digest()
        return nonce, raw_ct + tag

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        if len(ciphertext) <= 32:
            raise SecurityError("Ciphertext truncated.")
        enc_key, mac_key = self._split_keys(key)
        raw_ct, tag = ciphertext[:-32], ciphertext[-32:]
        expected_tag = hmac.new(mac_key, nonce + aad + raw_ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise SecurityError("Authentication tag mismatch (HMAC verification failed).")
        return self._run_openssl("-d", enc_key.hex(), raw_ct)


def get_crypto_backend() -> AEADCipherBackend:
    """Return the strongest available authenticated encryption backend."""
    if HAS_CRYPTOGRAPHY:
        return CryptographyAESGCMBackend()
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        return OpenSSLEncryptThenMACBackend(openssl_bin)
    raise CryptoDependencyError(
        "Strong encryption backend unavailable. On Kali/Debian install: "
        "sudo apt-get install -y python3-cryptography"
    )


@dataclass(frozen=True)
class EncryptedBlob:
    nonce_b64: str
    ciphertext_b64: str
    salt_b64: str = ""


class VaultCrypto:
    """Handles Vault Master Key (VMK) envelope wrapping and RDP secret encryption."""

    def __init__(self, backend: AEADCipherBackend | None = None) -> None:
        self.backend = backend or get_crypto_backend()

    @staticmethod
    def generate_master_key() -> bytes:
        return os.urandom(32)

    def wrap_master_key(self, vmk: bytes, user_password: str, username: str) -> EncryptedBlob:
        salt = os.urandom(16)
        kek = derive_key(user_password, salt, 32)
        aad = f"vmk-wrap:{username}".encode("utf-8")
        nonce, ct = self.backend.encrypt(kek, vmk, aad)
        return EncryptedBlob(
            nonce_b64=base64.urlsafe_b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.urlsafe_b64encode(ct).decode("ascii"),
            salt_b64=base64.urlsafe_b64encode(salt).decode("ascii"),
        )

    def unwrap_master_key(self, blob: EncryptedBlob, user_password: str, username: str) -> bytes:
        salt = base64.urlsafe_b64decode(blob.salt_b64.encode("ascii"))
        nonce = base64.urlsafe_b64decode(blob.nonce_b64.encode("ascii"))
        ct = base64.urlsafe_b64decode(blob.ciphertext_b64.encode("ascii"))
        kek = derive_key(user_password, salt, 32)
        aad = f"vmk-wrap:{username}".encode("utf-8")
        vmk = self.backend.decrypt(kek, nonce, ct, aad)
        if len(vmk) != 32:
            raise SecurityError("Unwrapped VMK length is invalid.")
        return vmk

    def encrypt_secret(self, vmk: bytes, secret: str, context: str) -> EncryptedBlob:
        nonce, ct = self.backend.encrypt(vmk, secret.encode("utf-8"), context.encode("utf-8"))
        return EncryptedBlob(
            nonce_b64=base64.urlsafe_b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.urlsafe_b64encode(ct).decode("ascii"),
        )

    def decrypt_secret(self, vmk: bytes, blob: EncryptedBlob, context: str) -> str:
        nonce = base64.urlsafe_b64decode(blob.nonce_b64.encode("ascii"))
        ct = base64.urlsafe_b64decode(blob.ciphertext_b64.encode("ascii"))
        raw = self.backend.decrypt(vmk, nonce, ct, context.encode("utf-8"))
        return raw.decode("utf-8")
