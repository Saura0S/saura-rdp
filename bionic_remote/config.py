"""Configuration, path management, and strict input validation for BionicRemote."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path

APP_NAME = "BionicRemote"
SHARE_NAME = "BionicShare"
DEFAULT_SHARE_DIR = "/srv/samba/BionicShare"

# Safety bounds
MAX_SCAN_HOSTS = 4096
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 60
DEFAULT_IDLE_LOCK_MINUTES = 15
ALLOWED_ROLES = ("admin", "operator")
ALLOWED_SCAN_ENGINES = ("nmap", "arp-scan", "fping")

USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{2,31}$")
RDP_USER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\\@ -]{0,63}$")
HOSTNAME_RE = re.compile(r"^(?=.{1,63}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,32}$")


def get_project_root() -> Path:
    """Return the root directory of the BionicRemote project."""
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    """Return the user-private application data directory (chmod 0700 on POSIX)."""
    env_override = os.environ.get("BIONIC_REMOTE_DATA_DIR")
    if env_override:
        data_dir = Path(env_override).expanduser().resolve()
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME")
        base = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
        data_dir = base / "bionic_remote"

    data_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(data_dir, 0o700)
    return data_dir


def enforce_private_file_perms(path: Path) -> None:
    """Ensure sensitive files are readable/writable only by the owner on POSIX."""
    if os.name == "posix" and path.exists():
        os.chmod(path, 0o600)


def validate_app_username(username: str) -> str:
    """Validate an application operator username."""
    cleaned = username.strip()
    if not USERNAME_RE.fullmatch(cleaned):
        raise ValueError(
            "Username must be 3-32 characters, start with a letter, and contain only letters, digits, '.', '_', or '-'."
        )
    return cleaned


def validate_rdp_username(username: str) -> str:
    """Validate an RDP login username (supports DOMAIN\\user and user@domain)."""
    cleaned = username.strip()
    if not cleaned or not RDP_USER_RE.fullmatch(cleaned):
        raise ValueError("Invalid RDP username; control characters and shell symbols are not permitted.")
    if any(ch in cleaned for ch in ("\n", "\r", "\x00", ";", "&", "|", "`", "$")):
        raise ValueError("RDP username contains disallowed characters.")
    return cleaned


def validate_interface_name(iface: str) -> str:
    """Validate a network interface name."""
    cleaned = iface.strip()
    if not IFACE_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid interface name: {iface!r}")
    return cleaned


def is_authorized_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only for private RFC1918, loopback, or link-local lab addresses."""
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        return False
    return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)


def validate_private_cidr(cidr: str) -> ipaddress.IPv4Network:
    """Parse and enforce that a scan target CIDR is strictly a bounded private LAN subnet."""
    cleaned = cidr.strip()
    try:
        network = ipaddress.IPv4Network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 CIDR '{cidr}': {exc}") from exc

    if network.network_address.is_unspecified or network.network_address.is_multicast:
        raise ValueError(f"Network '{network}' is not a valid unicast LAN range.")

    if not (network.is_private or network.is_loopback or network.is_link_local):
        raise ValueError(
            f"Safety block: '{network}' is not a private RFC1918/local subnet. "
            "Public internet scanning is disabled by policy."
        )

    if network.num_addresses > MAX_SCAN_HOSTS:
        raise ValueError(
            f"Safety block: '{network}' contains {network.num_addresses} addresses, "
            f"exceeding the local lab cap of {MAX_SCAN_HOSTS} hosts (/20 or smaller)."
        )
    return network


def validate_private_target(target: str, resolve_hostname: bool = False) -> str:
    """Validate a target IPv4 address or local lab hostname.

    When ``resolve_hostname`` is True, resolves all A/AAAA records and verifies every
    returned address is strictly private/local, returning a pinned IPv4 address to
    prevent public-target bypasses and DNS rebinding.
    """
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty.")

    try:
        ip_obj = ipaddress.IPv4Address(cleaned)
    except ValueError:
        if not HOSTNAME_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid target IP or hostname: {target!r}")
        if resolve_hostname:
            try:
                infos = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(f"Could not resolve hostname '{cleaned}': {exc}") from exc
            resolved_ipv4: list[str] = []
            for family, _, _, _, sockaddr in infos:
                addr_str = sockaddr[0].split("%", 1)[0]
                addr_obj = ipaddress.ip_address(addr_str)
                if not is_authorized_private_ip(addr_obj):
                    raise ValueError(
                        f"Safety block: '{cleaned}' resolves to non-private address {addr_obj}."
                    )
                if family == socket.AF_INET:
                    resolved_ipv4.append(str(addr_obj))
            if not resolved_ipv4:
                raise ValueError(f"Hostname '{cleaned}' did not resolve to an IPv4 private address.")
            return resolved_ipv4[0]
        return cleaned

    if not is_authorized_private_ip(ip_obj):
        raise ValueError(
            f"Safety block: '{ip_obj}' is not a private RFC1918/local IP address."
        )
    return str(ip_obj)


def validate_port(port: int) -> int:
    """Validate a TCP port number."""
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer between 1 and 65535 (got {port!r}).")
    return port
