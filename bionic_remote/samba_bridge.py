"""Safe inspection and invocation bridge for remote_access.sh and Samba BionicShare."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import (
    DEFAULT_SHARE_DIR,
    SHARE_NAME,
    get_project_root,
    validate_app_username,
    validate_private_cidr,
)


@dataclass(frozen=True)
class SambaStatus:
    script_path: Path
    script_exists: bool
    smbd_installed: bool
    smbd_service_state: str
    share_dir: str
    share_dir_exists: bool
    bionicshare_configured: bool
    smb_encryption_enforced: bool
    details: str


def get_remote_access_script() -> Path:
    return get_project_root() / "remote_access.sh"


def inspect_bionic_share(share_dir: str = DEFAULT_SHARE_DIR) -> SambaStatus:
    """Read local Samba service state and BionicShare configuration without elevation."""
    script = get_remote_access_script()
    smbd_bin = shutil.which("smbd")
    testparm_bin = shutil.which("testparm")
    systemctl_bin = shutil.which("systemctl")

    service_state = "unknown"
    if systemctl_bin:
        proc = subprocess.run(
            [systemctl_bin, "is-active", "smbd"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        service_state = proc.stdout.strip() or proc.stderr.strip() or "inactive"
    elif not smbd_bin:
        service_state = "not installed"

    configured = False
    encrypted = False
    details_lines: list[str] = []

    smb_conf = Path("/etc/samba/smb.conf")
    if smb_conf.exists() and testparm_bin:
        proc = subprocess.run(
            [testparm_bin, "-s", "--section-name", SHARE_NAME, str(smb_conf)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0 and f"[{SHARE_NAME}]" in proc.stdout:
            configured = True
            details_lines.append(proc.stdout.strip())
            if "smb encrypt = required" in proc.stdout.lower():
                encrypted = True
    elif smb_conf.exists():
        text = smb_conf.read_text(encoding="utf-8", errors="replace")
        configured = f"[{SHARE_NAME}]" in text
        encrypted = "smb encrypt = required" in text.lower()

    if not details_lines:
        if os.name != "posix":
            details_lines.append("Windows host detected: run remote_access.sh on Kali Linux to inspect/configure Samba.")
        elif not smb_conf.exists():
            details_lines.append("/etc/samba/smb.conf not found yet.")
        elif not configured:
            details_lines.append(f"[{SHARE_NAME}] is not configured in /etc/samba/smb.conf yet.")

    return SambaStatus(
        script_path=script,
        script_exists=script.exists(),
        smbd_installed=bool(smbd_bin),
        smbd_service_state=service_state,
        share_dir=share_dir,
        share_dir_exists=Path(share_dir).exists(),
        bionicshare_configured=configured,
        smb_encryption_enforced=encrypted,
        details="\n".join(details_lines),
    )


def build_remote_access_command(
    *,
    share_dir: str = DEFAULT_SHARE_DIR,
    samba_user: str = "bionicuser",
    allow_cidr: str = "",
    read_only: bool = False,
    dry_run: bool = False,
    use_password_stdin: bool = False,
    install_deps: bool = False,
) -> list[str]:
    """Validate parameters and build argument list for remote_access.sh."""
    script = get_remote_access_script()
    if not share_dir.startswith("/") or any(c in share_dir for c in ("\n", "\r", "\x00", ";", "&", "|", "`", "$")):
        raise ValueError("Invalid share directory path.")
    clean_user = validate_app_username(samba_user)
    cmd = ["bash", str(script), "--share-dir", share_dir, "--user", clean_user]

    if allow_cidr.strip():
        net = validate_private_cidr(allow_cidr)
        cmd.extend(["--allow-cidr", str(net)])
    if read_only:
        cmd.append("--read-only")
    if install_deps:
        cmd.append("--install-deps")
    if use_password_stdin:
        cmd.append("--password-stdin")
    if dry_run:
        cmd.append("--dry-run")
    return cmd


def run_remote_access_dry_run(
    *,
    share_dir: str = DEFAULT_SHARE_DIR,
    samba_user: str = "bionicuser",
    allow_cidr: str = "",
    read_only: bool = False,
) -> tuple[bool, str]:
    """Run remote_access.sh --dry-run safely without root privileges."""
    cmd = build_remote_access_command(
        share_dir=share_dir,
        samba_user=samba_user,
        allow_cidr=allow_cidr,
        read_only=read_only,
        dry_run=True,
    )
    if not shutil.which("bash"):
        return False, "Bash is not available on this host. Preview CLI:\n" + " ".join(cmd)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def run_remote_access_elevated(
    *,
    share_dir: str,
    samba_user: str,
    samba_password: str,
    allow_cidr: str = "",
    read_only: bool = False,
    install_deps: bool = True,
) -> tuple[bool, str]:
    """Execute remote_access.sh with pkexec (or direct root) passing the password via stdin."""
    base_cmd = build_remote_access_command(
        share_dir=share_dir,
        samba_user=samba_user,
        allow_cidr=allow_cidr,
        read_only=read_only,
        dry_run=False,
        use_password_stdin=True,
        install_deps=install_deps,
    )

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        full_cmd = base_cmd
    else:
        pkexec_bin = shutil.which("pkexec")
        if not pkexec_bin:
            return (
                False,
                "Graphical elevation (pkexec) not found. Run manually in a terminal:\n"
                + "sudo "
                + " ".join(
                    build_remote_access_command(
                        share_dir=share_dir,
                        samba_user=samba_user,
                        allow_cidr=allow_cidr,
                        read_only=read_only,
                        dry_run=False,
                        use_password_stdin=False,
                        install_deps=install_deps,
                    )
                ),
            )
        full_cmd = [pkexec_bin] + base_cmd

    proc = subprocess.run(
        full_cmd,
        input=samba_password + "\n",
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output
