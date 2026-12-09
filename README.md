# BionicRemote Suite (Kali Linux Lab & Cyberstudies Tool)

A safety-first Kali Linux administrative suite that combines automated hardened Samba file sharing (**BionicShare**), real-time LAN device discovery (`nmap`, `arp-scan`, `fping`), an encrypted RDP credential vault, role-based access control, and a Tkinter GUI integrated with `rdesktop`.

> **Authorized Use Only:** Designed strictly for cybersecurity students, home labs, and authorized local environments. Network discovery and RDP connections are technically restricted to private RFC1918/local subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`), and every operator action is recorded in a local audit log.

---

## Project Structure

- `remote_access.sh` — Hardened Bash script that creates `/srv/samba/BionicShare`, sets strict group permissions, creates a non-login Samba user, enforces SMB3 + transport encryption, and validates `/etc/samba/smb.conf` with `testparm`.
- `app.py` — GUI launcher (`python3 app.py`).
- `bionic_remote/config.py` — Private-LAN bounds, regex validators, and owner-only file permissions (`0700`/`0600`).
- `bionic_remote/security.py` — `scrypt` password hashing, complexity enforcement, and AES-256-GCM envelope encryption.
- `bionic_remote/storage.py` — Thread-safe SQLite repository for users, RBAC (`admin`/`operator`), per-target ACLs, and encrypted RDP profiles.
- `bionic_remote/scanner.py` — Real-time LAN discovery supporting `nmap`, `arp-scan`, and `fping` (with optional TCP connect check on `3389`/`445`).
- `bionic_remote/rdp_manager.py` — `rdesktop` integration using `-p -` (`stdin`) secret passing so credentials never appear in `ps` or `/proc`.
- `bionic_remote/samba_bridge.py` — Status inspection and safe `--dry-run` / `pkexec` bridge for `remote_access.sh`.
- `bionic_remote/audit.py` — Append-only JSON-lines security audit log with automatic secret redaction.
- `tests/test_suite.py` — Unit tests covering validation, cryptography, RBAC/ACLs, parsers, and command builders.

---

## Kali Linux Setup

1. Install required system packages:
   ```bash
   sudo apt-get update
   sudo apt-get install -y \
       samba samba-common-bin \
       nmap arp-scan fping \
       rdesktop \
       python3-tk python3-cryptography
   ```
   *(Optional: `policykit-1` if launching `remote_access.sh` directly from the GUI with `pkexec`.)*

2. Make `remote_access.sh` executable:
   ```bash
   chmod +x remote_access.sh
   ```

---

## 1. Automated SMB Setup (`remote_access.sh`)

Preview planned changes safely without root:
```bash
./remote_access.sh --dry-run
```

Apply the hardened `BionicShare` configuration (prompts interactively without echoing your password):
```bash
sudo ./remote_access.sh
```

Useful options:
```bash
# Custom directory, user, and private subnet allowlist
sudo ./remote_access.sh --share-dir /srv/samba/BionicShare --user labuser --allow-cidr 192.168.1.0/24

# Check current BionicShare and smbd status
./remote_access.sh --status

# Remove [BionicShare] cleanly while preserving files
sudo ./remote_access.sh --disable
```

### Samba Hardening Applied
- `server min protocol = SMB3` (disables vulnerable SMBv1/SMBv2)
- `smb encrypt = required` and `server signing = mandatory`
- `map to guest = Never`, `guest ok = no`, `restrict anonymous = 2`
- `valid users = @bionicshare` with `2770` directory permissions
- `hosts allow = 127.0.0.1 <detected_private_lan_cidr>` and `hosts deny = 0.0.0.0/0`
- Automatic timestamped backup of `/etc/samba/smb.conf` and `testparm -s` syntax validation

---

## 2. Launching the GUI (`app.py`)

```bash
python3 app.py
```

### First-Run & Security Workflow
1. **Initial Setup**: Acknowledge the Authorized Educational & Lab Use Policy and create the initial `admin` account (password >= 10 characters). This generates a random 256-bit Vault Master Key wrapped via `scrypt` + AES-256-GCM.
2. **LAN Discovery**: Choose a local interface/subnet and engine (`nmap`, `arp-scan`, or `fping`), then click **Start Scan** to watch active devices appear in real time. *(Note: `arp-scan` requires root / `CAP_NET_RAW`; `nmap` and `fping` work without root.)*
3. **Remote Desktop (`rdesktop`)**: Select any discovered host and click **Connect with rdesktop** using an encrypted vault profile or manual credentials. Passwords are piped securely to `rdesktop` via `stdin` (`-p -`) and encryption is never disabled.
4. **Users & Access Control**: Admins can create `operator` accounts and assign per-IP Device ACLs (`Grant` / `Revoke`). Operators can only view profiles and open `rdesktop` sessions for targets explicitly granted to them.
5. **BionicShare & Audit Log**: Inspect live Samba status, preview/apply `remote_access.sh`, and review all authentication, scan, ACL, and RDP audit events.

*(Note: If a Windows lab target enforces Network Level Authentication / CredSSP and `rdesktop` fails to negotiate NLA, ensure your lab VM allows TLS/RDP security or install `freerdp2-x11` if needed.)*

---

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
