"""Secure rdesktop remote desktop session launcher and process tracker."""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .audit import AuditLogger
from .config import validate_port, validate_private_target, validate_rdp_username
from .storage import AppUser, AuthorizationError, VaultStorage

RESOLUTION_RE = re.compile(r"^\d{3,4}x\d{3,4}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")


@dataclass
class RDPSession:
    session_id: str
    actor: str
    host: str
    port: int
    rdp_username: str
    started_at: str
    status: str
    pid: int
    exit_code: int | None = None
    process: subprocess.Popen[str] | None = None


def validate_resolution(resolution: str) -> str:
    cleaned = resolution.strip().lower()
    if not RESOLUTION_RE.fullmatch(cleaned):
        raise ValueError("Resolution must look like WxH (e.g., 1280x800).")
    w, h = (int(x) for x in cleaned.split("x"))
    if not (640 <= w <= 3840 and 480 <= h <= 2160):
        raise ValueError("Resolution dimensions must be within 640x480 .. 3840x2160.")
    return cleaned


def build_rdesktop_command(
    *,
    host: str,
    port: int = 3389,
    rdp_username: str,
    domain: str = "",
    use_stdin_password: bool = False,
    resolution: str = "1280x800",
    color_depth: int = 24,
    binary_path: str | None = None,
) -> list[str]:
    """Construct a safe argument list for `rdesktop`.

    Security guarantees:
      - Uses shell=False argument list (no shell injection).
      - Validates target as private RFC1918/local IP or authorized LAN hostname.
      - Never passes plaintext passwords in command-line arguments (uses `-p -` via stdin).
      - Never passes `-e` or `-E` (keeps full RDP encryption enabled).
    """
    rdesktop_bin = binary_path or shutil.which("rdesktop")
    if not rdesktop_bin:
        raise FileNotFoundError(
            "The 'rdesktop' binary was not found. Install it on Kali Linux with: "
            "sudo apt-get update && sudo apt-get install -y rdesktop"
        )

    clean_host = validate_private_target(host, resolve_hostname=True)
    clean_port = validate_port(port)
    clean_user = validate_rdp_username(rdp_username)
    clean_res = validate_resolution(resolution)
    if color_depth not in (15, 16, 24, 32):
        raise ValueError("Color depth must be 15, 16, 24, or 32.")

    cmd = [
        rdesktop_bin,
        "-u",
        clean_user,
        "-g",
        clean_res,
        "-a",
        str(color_depth),
        "-z",
        "-T",
        f"BionicRemote - {clean_host}",
    ]

    clean_domain = domain.strip()
    if clean_domain:
        if not DOMAIN_RE.fullmatch(clean_domain):
            raise ValueError("Invalid domain name.")
        cmd.extend(["-d", clean_domain])

    if use_stdin_password:
        # `-p -` makes rdesktop read the password from stdin instead of /proc/<pid>/cmdline.
        cmd.extend(["-p", "-"])

    target_spec = clean_host if clean_port == 3389 else f"{clean_host}:{clean_port}"
    cmd.append(target_spec)
    return cmd


class RDPManager:
    """Authorizes, launches, and monitors rdesktop sessions."""

    def __init__(self, storage: VaultStorage, audit: AuditLogger | None = None) -> None:
        self.storage = storage
        self.audit = audit or storage.audit
        self._sessions: dict[str, RDPSession] = {}
        self._lock = threading.RLock()

    def list_sessions(self) -> list[RDPSession]:
        with self._lock:
            return list(self._sessions.values())

    def connect(
        self,
        *,
        actor: AppUser,
        host: str,
        port: int = 3389,
        rdp_username: str,
        password: str = "",
        domain: str = "",
        resolution: str = "1280x800",
        color_depth: int = 24,
        on_update: Callable[[RDPSession, str], None] | None = None,
    ) -> RDPSession:
        clean_host = validate_private_target(host, resolve_hostname=True)
        if not self.storage.can_access_host(actor, clean_host):
            self.audit.log(
                actor=actor.username,
                action="RDP_ACCESS_DENIED",
                target=clean_host,
                outcome="DENIED",
            )
            raise AuthorizationError(
                f"Access control denied: '{actor.username}' is not permitted to connect to {clean_host}."
            )

        has_secret = bool(password)
        cmd = build_rdesktop_command(
            host=clean_host,
            port=port,
            rdp_username=rdp_username,
            domain=domain,
            use_stdin_password=has_secret,
            resolution=resolution,
            color_depth=color_depth,
        )

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if has_secret else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        if has_secret and proc.stdin is not None:
            try:
                proc.stdin.write(password + "\n")
                proc.stdin.flush()
            finally:
                proc.stdin.close()

        session = RDPSession(
            session_id=uuid.uuid4().hex[:8],
            actor=actor.username,
            host=clean_host,
            port=port,
            rdp_username=rdp_username,
            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            status="Running",
            pid=proc.pid,
            process=proc,
        )
        with self._lock:
            self._sessions[session.session_id] = session

        self.audit.log(
            actor=actor.username,
            action="RDP_SESSION_START",
            target=f"{clean_host}:{port}",
            outcome="STARTED",
            details={"rdp_user": rdp_username, "pid": proc.pid, "stdin_auth": has_secret},
        )

        def _watch() -> None:
            output_msg = ""
            if proc.stdout is not None:
                output_msg = proc.stdout.read().strip()
            rc = proc.wait()
            with self._lock:
                session.exit_code = rc
                session.status = "Closed" if rc == 0 else f"Exited ({rc})"
            self.audit.log(
                actor=actor.username,
                action="RDP_SESSION_END",
                target=f"{clean_host}:{port}",
                outcome=session.status,
                details={"pid": proc.pid},
            )
            if on_update:
                on_update(session, output_msg)

        threading.Thread(target=_watch, daemon=True, name=f"RDPWatch-{session.session_id}").start()
        return session

    def terminate_session(self, session_id: str, actor: AppUser) -> bool:
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None or session.process is None:
            return False
        if actor.role != "admin" and session.actor != actor.username:
            raise AuthorizationError("Cannot terminate another user's RDP session.")
        if session.process.poll() is None:
            session.process.terminate()
            try:
                session.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                session.process.kill()
            self.audit.log(
                actor=actor.username,
                action="RDP_SESSION_TERMINATE",
                target=f"{session.host}:{session.port}",
                outcome="TERMINATED",
            )
            return True
        return False

    def terminate_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for sess in sessions:
            if sess.process and sess.process.poll() is None:
                sess.process.terminate()
