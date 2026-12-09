"""Real-time authorized LAN device discovery using nmap, arp-scan, or fping."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .config import (
    ALLOWED_SCAN_ENGINES,
    validate_interface_name,
    validate_private_cidr,
    validate_private_target,
)

NMAP_REPORT_WITH_HOST_RE = re.compile(
    r"^Nmap scan report for\s+(.+?)\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s*$"
)
NMAP_REPORT_IP_ONLY_RE = re.compile(
    r"^Nmap scan report for\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$"
)
NMAP_LATENCY_RE = re.compile(r"^Host is up\s*\(([^)]+?)\s+latency\)\.")
NMAP_MAC_RE = re.compile(r"^MAC Address:\s+([0-9A-Fa-f:]{17})\s*(?:\((.+)\))?\s*$")
ARP_SCAN_LINE_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f:]{17})\s+(.*)$"
)
IPV4_LINE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})$")


@dataclass
class NetworkInterfaceInfo:
    interface: str
    local_ip: str
    cidr: str

    def display_label(self) -> str:
        return f"{self.interface} ({self.cidr} - host {self.local_ip})"


@dataclass
class DiscoveredDevice:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    latency: str = ""
    services: str = ""
    source: str = ""
    status: str = "Online"


def detect_local_networks() -> list[NetworkInterfaceInfo]:
    """Discover active private IPv4 LAN subnets configured on local interfaces."""
    results: list[NetworkInterfaceInfo] = []
    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            proc = subprocess.run(
                [ip_bin, "-j", "-4", "addr", "show", "scope", "global"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                for iface_entry in data:
                    ifname = str(iface_entry.get("ifname", ""))
                    for addr_info in iface_entry.get("addr_info", []):
                        local_ip = str(addr_info.get("local", ""))
                        prefix = addr_info.get("prefixlen")
                        if not local_ip or prefix is None:
                            continue
                        try:
                            iface = ipaddress.IPv4Interface(f"{local_ip}/{prefix}")
                            if iface.ip.is_private and not iface.ip.is_loopback:
                                net = iface.network
                                if net.num_addresses <= 4096:
                                    cidr_str = str(net)
                                else:
                                    cidr_str = str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
                                results.append(
                                    NetworkInterfaceInfo(
                                        interface=ifname,
                                        local_ip=local_ip,
                                        cidr=cidr_str,
                                    )
                                )
                        except ValueError:
                            continue
        except (OSError, json.JSONDecodeError, subprocess.SubprocessError):
            pass

    if not results:
        # Cross-platform / offline socket heuristic fallback
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("10.255.255.255", 1))
                local_ip = sock.getsockname()[0]
            ip_obj = ipaddress.IPv4Address(local_ip)
            if ip_obj.is_private and not ip_obj.is_loopback:
                net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                results.append(NetworkInterfaceInfo(interface="default", local_ip=local_ip, cidr=str(net)))
        except OSError:
            pass

    if not results:
        results.append(NetworkInterfaceInfo(interface="loopback", local_ip="127.0.0.1", cidr="127.0.0.0/29"))
    return results


def read_local_arp_table() -> dict[str, str]:
    """Read known IP -> MAC mappings from Linux /proc/net/arp or `ip neigh`."""
    mapping: dict[str, str] = {}
    proc_arp = Path("/proc/net/arp")
    if proc_arp.exists():
        try:
            for line in proc_arp.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    ip_str, mac_str = parts[0], parts[3].lower()
                    if mac_str != "00:00:00:00:00:00" and ":" in mac_str:
                        mapping[ip_str] = mac_str.upper()
        except OSError:
            pass
    if mapping:
        return mapping

    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            proc = subprocess.run(
                [ip_bin, "-4", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    m = re.search(r"^(\d+\.\d+\.\d+\.\d+)\b.*\blladdr\s+([0-9a-fA-F:]{17})\b", line)
                    if m:
                        mapping[m.group(1)] = m.group(2).upper()
        except (OSError, subprocess.SubprocessError):
            pass
    return mapping


def parse_arp_scan_line(line: str) -> DiscoveredDevice | None:
    """Parse a single line from `arp-scan` stdout."""
    m = ARP_SCAN_LINE_RE.match(line.strip())
    if not m:
        return None
    ip_str, mac_str, vendor = m.group(1), m.group(2).upper(), m.group(3).strip()
    try:
        validate_private_target(ip_str)
    except ValueError:
        return None
    return DiscoveredDevice(
        ip=ip_str,
        mac=mac_str,
        vendor=vendor,
        source="arp-scan",
        status="Online",
    )


def parse_fping_line(line: str) -> DiscoveredDevice | None:
    """Parse a single alive IP line from `fping -a -g` stdout."""
    cleaned = line.strip()
    m = IPV4_LINE_RE.match(cleaned)
    if not m:
        return None
    ip_str = m.group(1)
    try:
        validate_private_target(ip_str)
    except ValueError:
        return None
    return DiscoveredDevice(ip=ip_str, source="fping", status="Online")


class NmapOutputParser:
    """Incremental line parser for `nmap -sn` real-time stdout."""

    def __init__(self) -> None:
        self._current: DiscoveredDevice | None = None

    def feed_line(self, line: str) -> DiscoveredDevice | None:
        """Feed one stdout line; returns a finalized DiscoveredDevice when complete."""
        stripped = line.strip()
        completed: DiscoveredDevice | None = None

        m_host = NMAP_REPORT_WITH_HOST_RE.match(stripped)
        m_ip = NMAP_REPORT_IP_ONLY_RE.match(stripped)

        if m_host or m_ip:
            if self._current is not None and self._current.status == "Online":
                completed = self._current
            if m_host:
                hostname, ip_str = m_host.group(1).strip(), m_host.group(2)
            else:
                hostname, ip_str = "", m_ip.group(1)  # type: ignore[union-attr]
            try:
                validate_private_target(ip_str)
                self._current = DiscoveredDevice(
                    ip=ip_str,
                    hostname=hostname,
                    source="nmap",
                    status="Pending",
                )
            except ValueError:
                self._current = None
            return completed

        if self._current is None:
            return None

        m_lat = NMAP_LATENCY_RE.match(stripped)
        if m_lat:
            self._current.latency = m_lat.group(1).strip()
            self._current.status = "Online"
            return None

        m_mac = NMAP_MAC_RE.match(stripped)
        if m_mac:
            self._current.mac = m_mac.group(1).upper()
            self._current.vendor = (m_mac.group(2) or "").strip()
            done = self._current
            self._current = None
            return done

        if stripped.startswith("Nmap done:") and self._current.status == "Online":
            done = self._current
            self._current = None
            return done

        return None

    def flush(self) -> DiscoveredDevice | None:
        if self._current is not None and self._current.status == "Online":
            done = self._current
            self._current = None
            return done
        self._current = None
        return None


def probe_local_rdp_smb(ip_str: str, timeout: float = 0.5) -> str:
    """Perform a benign TCP connect check on authorized LAN hosts for RDP (3389) and SMB (445)."""
    validate_private_target(ip_str)
    open_ports: list[str] = []
    for port, label in ((3389, "RDP:3389"), (445, "SMB:445")):
        try:
            with socket.create_connection((ip_str, port), timeout=timeout):
                open_ports.append(label)
        except OSError:
            continue
    return ", ".join(open_ports) if open_ports else "None detected"


def resolve_hostname_safe(ip_str: str) -> str:
    """Best-effort reverse DNS lookup for local host labeling."""
    try:
        name, _, _ = socket.gethostbyaddr(ip_str)
        return name
    except OSError:
        return ""


def build_scan_command(
    engine: str,
    cidr: str,
    interface: str = "",
) -> list[str]:
    """Validate inputs and construct a safe argument-list command for LAN discovery."""
    if engine not in ALLOWED_SCAN_ENGINES:
        raise ValueError(f"Unsupported scan engine '{engine}'. Choose one of {ALLOWED_SCAN_ENGINES}.")

    net = validate_private_cidr(cidr)
    binary = shutil.which(engine)
    if not binary:
        raise FileNotFoundError(
            f"Scanner binary '{engine}' not found in PATH. Install it with: sudo apt-get install -y {engine}"
        )

    clean_iface = validate_interface_name(interface) if interface.strip() else ""
    if clean_iface in ("default", "loopback"):
        clean_iface = ""

    cmd: list[str]
    if engine == "nmap":
        cmd = [binary, "-sn", "--max-hostgroup", "16", "--stats-every", "2s", str(net)]
    elif engine == "arp-scan":
        if clean_iface:
            cmd = [binary, "--interface", clean_iface, str(net)]
        else:
            cmd = [binary, "--localnet"]
    else:  # fping
        cmd = [binary, "-a", "-q", "-g", str(net)]

    stdbuf_bin = shutil.which("stdbuf")
    if stdbuf_bin:
        cmd = [stdbuf_bin, "-oL"] + cmd
    return cmd


class NetworkScanner:
    """Executes bounded private-LAN discovery and streams device discoveries in real time."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[str] | None = None
        self._cancel_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self._cancel_event.set()
        with self._lock:
            proc = self._proc
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    def start_scan(
        self,
        *,
        engine: str,
        cidr: str,
        interface: str = "",
        check_services: bool = False,
        on_device: Callable[[DiscoveredDevice], None],
        on_log: Callable[[str], None] | None = None,
        on_complete: Callable[[bool, str], None] | None = None,
    ) -> None:
        if self.is_running():
            raise RuntimeError("A LAN discovery scan is already in progress.")

        cmd = build_scan_command(engine=engine, cidr=cidr, interface=interface)
        self._cancel_event.clear()

        def _worker() -> None:
            devices_seen: dict[str, DiscoveredDevice] = {}
            arp_cache = read_local_arp_table()
            nmap_parser = NmapOutputParser()
            pool = ThreadPoolExecutor(max_workers=8)
            enrichment_futures = []

            def _emit_and_enrich(dev: DiscoveredDevice) -> None:
                if not dev.mac and dev.ip in arp_cache:
                    dev.mac = arp_cache[dev.ip]
                is_new = dev.ip not in devices_seen
                devices_seen[dev.ip] = dev
                on_device(dev)

                if is_new:
                    def _enrich(target_dev: DiscoveredDevice) -> None:
                        if self._cancel_event.is_set():
                            return
                        changed = False
                        if not target_dev.hostname:
                            rdns = resolve_hostname_safe(target_dev.ip)
                            if rdns:
                                target_dev.hostname = rdns
                                changed = True
                        if not target_dev.mac:
                            fresh_arp = read_local_arp_table()
                            if target_dev.ip in fresh_arp:
                                target_dev.mac = fresh_arp[target_dev.ip]
                                changed = True
                        if check_services:
                            target_dev.services = probe_local_rdp_smb(target_dev.ip)
                            changed = True
                        if changed and not self._cancel_event.is_set():
                            on_device(target_dev)

                    enrichment_futures.append(pool.submit(_enrich, dev))

            try:
                if on_log:
                    on_log(f"Starting {engine} discovery on authorized subnet {cidr}...")
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                with self._lock:
                    self._proc = proc

                stderr_chunks: list[str] = []

                def _drain_stderr() -> None:
                    if proc.stderr is not None:
                        stderr_chunks.append(proc.stderr.read())

                stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
                stderr_thread.start()

                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    if self._cancel_event.is_set():
                        break
                    line = raw_line.rstrip("\r\n")
                    if engine == "nmap":
                        dev = nmap_parser.feed_line(line)
                        if dev:
                            _emit_and_enrich(dev)
                    elif engine == "arp-scan":
                        dev = parse_arp_scan_line(line)
                        if dev:
                            _emit_and_enrich(dev)
                    else:
                        dev = parse_fping_line(line)
                        if dev:
                            _emit_and_enrich(dev)

                if engine == "nmap" and not self._cancel_event.is_set():
                    tail_dev = nmap_parser.flush()
                    if tail_dev:
                        _emit_and_enrich(tail_dev)

                rc = proc.wait()
                stderr_thread.join(timeout=2)
                stderr_text = "".join(stderr_chunks).strip()

                for fut in enrichment_futures:
                    if self._cancel_event.is_set():
                        break
                    try:
                        fut.result(timeout=2)
                    except Exception:
                        pass

                if self._cancel_event.is_set():
                    if on_complete:
                        on_complete(False, f"Scan cancelled ({len(devices_seen)} hosts discovered).")
                    return

                # Note: fping returns exit code 1 when some hosts in range are unreachable, which is normal.
                ok = (rc == 0) or (engine == "fping" and rc in (0, 1))
                if not ok:
                    hint = ""
                    if "you must be root" in stderr_text.lower() or "pcap" in stderr_text.lower():
                        hint = " (Hint: arp-scan requires root/CAP_NET_RAW; use nmap/fping or launch with sudo.)"
                    msg = f"{engine} exited with code {rc}: {stderr_text or 'scan failed'}{hint}"
                    if on_complete:
                        on_complete(False, msg)
                    return

                if stderr_text and on_log:
                    on_log(stderr_text)
                if on_complete:
                    on_complete(True, f"Scan complete: {len(devices_seen)} active host(s) found on {cidr}.")
            except Exception as exc:
                if on_complete:
                    on_complete(False, f"Scanner error: {exc}")
            finally:
                pool.shutdown(wait=False)
                with self._lock:
                    self._proc = None

        self._thread = threading.Thread(target=_worker, daemon=True, name="BionicScanner")
        self._thread.start()


def _main_cli() -> int:
    parser = argparse.ArgumentParser(description="BionicRemote authorized LAN discovery CLI")
    parser.add_argument("--engine", choices=ALLOWED_SCAN_ENGINES, default="nmap")
    parser.add_argument("--cidr", required=True, help="Private LAN CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--interface", default="", help="Optional LAN interface name")
    parser.add_argument("--check-services", action="store_true", help="Check RDP (3389) and SMB (445)")
    args = parser.parse_args()

    done_ev = threading.Event()
    status_holder: dict[str, object] = {"ok": True, "msg": ""}

    def on_dev(dev: DiscoveredDevice) -> None:
        print(
            f"[HOST] {dev.ip:<15} | host={dev.hostname or '-':<24} | "
            f"mac={dev.mac or '-':<17} | svc={dev.services or '-'}"
        )

    def on_done(ok: bool, msg: str) -> None:
        status_holder["ok"] = ok
        status_holder["msg"] = msg
        done_ev.set()

    scanner = NetworkScanner()
    scanner.start_scan(
        engine=args.engine,
        cidr=args.cidr,
        interface=args.interface,
        check_services=args.check_services,
        on_device=on_dev,
        on_log=lambda m: print(f"[INFO] {m}"),
        on_complete=on_done,
    )
    done_ev.wait()
    print(status_holder["msg"])
    return 0 if status_holder["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main_cli())
