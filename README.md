# BionicRemote Suite (`saura-rdp`)

![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Debian-557C94?logo=kalilinux&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Encryption](https://img.shields.io/badge/Vault-AES--256--GCM%20%2B%20scrypt-22c55e)
![SMB](https://img.shields.io/badge/Samba-SMB3%20Encrypted-0284c7)
![License](https://img.shields.io/badge/License-MIT-slate)

**BionicRemote Suite** is a safety-first Kali Linux administrative & cyberstudies toolkit that integrates:

1. **Automated Hardened SMB3 File Sharing (`BionicShare`)** via `remote_access.sh`
2. **Real-Time LAN Device Discovery** via `nmap`, `arp-scan`, and `fping`
3. **Tkinter Desktop GUI** for live network monitoring, access control, and session management
4. **`rdesktop` Remote Desktop Integration** with secure `stdin` (`-p -`) credential passing
5. **Authentication, Envelope Encryption & Role-Based Access Control (RBAC)** with structured audit logging

> **Authorized Educational & Lab Use Policy:** BionicRemote is designed strictly for cybersecurity students, home lab topologies, and authorized local environments. Network scanning and remote desktop targets are programmatically constrained to private RFC1918 / loopback / link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`), and every action is written to an owner-only audit log.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Architecture & Data Flow](#architecture--data-flow)
- [Repository Layout & Module Explanations](#repository-layout--module-explanations)
- [Quick Start on Kali Linux](#quick-start-on-kali-linux)
- [1. Samba BionicShare Setup (`remote_access.sh`)](#1-samba-bionicshare-setup-remote_accesssh)
- [2. GUI Console Walkthrough (`app.py`)](#2-gui-console-walkthrough-apppy)
- [3. Standalone CLI Scanner](#3-standalone-cli-scanner)
- [Security & Safety Design](#security--safety-design)
- [Troubleshooting FAQ](#troubleshooting-faq)
- [Documentation & Testing](#documentation--testing)

---

## Key Capabilities

| Area | What It Does | Security & Safety Guarantees |
| :--- | :--- | :--- |
| **SMB Share Automation** | `remote_access.sh` creates `/srv/samba/BionicShare`, sets up a dedicated system group/user, and configures Samba as `BionicShare`. | Enforces `SMB3`, `smb encrypt = required`, `server signing = mandatory`, disables guests (`map to guest = Never`), restricts `hosts allow` to your private LAN CIDR, backs up `smb.conf`, and runs `testparm -s`. |
| **Real-Time LAN Discovery** | Discovers active hosts on your subnet using `nmap`, `arp-scan`, or `fping`, streaming IPs, hostnames, MACs, vendors, latencies, and optional `3389`/`445` availability live into the GUI. | Rejects public IPs and subnets larger than 4,096 hosts (`/20`); executes tools with `shell=False` argument lists; uses safe host discovery (`nmap -sn`, `arp-scan`, `fping -a -g`). |
| **Remote Desktop (`rdesktop`)** | Connects directly to selected LAN devices from the GUI, tracks active PIDs/exit states, and supports terminating sessions cleanly. | Never passes plaintext passwords on the command line (uses `-p -` over `stdin`), never disables RDP encryption (`-e`/`-E` omitted), and enforces per-user ACL checks before connecting. |
| **Encrypted Vault & RBAC** | Multi-user app login (`admin` / `operator`), per-target Device Access Control Lists (ACLs), and encrypted RDP profile storage. | Memory-hard `scrypt` password hashing, 5-attempt lockout, idle session auto-lock, and 256-bit `AES-256-GCM` envelope encryption with Associated Authenticated Data (`AAD`). |
| **Audit Trail** | Records authentication, scan, ACL, vault, and RDP events in `~/.local/share/bionic_remote/audit.log`. | Enforces `0600` POSIX permissions and automatically redacts any password/secret/token keys. |

---

## Architecture & Data Flow

### System Component Overview

```mermaid
flowchart LR
    UI["Tkinter GUI (gui.py / app.py)"] --> Auth["Auth & RBAC Storage (storage.py)"]
    UI --> Scan["LAN Scanner (scanner.py)"]
    UI --> RDP["rdesktop Manager (rdp_manager.py)"]
    UI --> SMB["Samba Bridge (samba_bridge.py)"]

    Auth --> Sec["scrypt + AES-256-GCM Vault (security.py)"]
    Auth --> DB["SQLite 0600 (bionic_remote.db)"]
    Auth --> Log["Audit Logger 0600 (audit.log)"]

    Scan --> Tools["nmap / arp-scan / fping"]
    RDP --> RDesk["rdesktop (-p - stdin)"]
    SMB --> Bash["remote_access.sh -> Samba (BionicShare)"]
```

### Envelope Encryption & Safe `rdesktop` Secret Passing

```mermaid
sequenceDiagram
    participant Op as Operator
    participant GUI as Tkinter GUI
    participant Vault as VaultStorage + AES-256-GCM
    participant RDP as rdesktop Process

    Op->>GUI: Sign in with password
    GUI->>Vault: Verify scrypt password hash
    Vault->>Vault: Derive KEK (scrypt) and unwrap 256-bit VMK
    Op->>GUI: Select LAN device and click Connect
    GUI->>Vault: Check RBAC / user_device_acl for target IP
    Vault->>Vault: Decrypt RDP password in memory (AAD-verified)
    Vault->>RDP: Spawn rdesktop -u user -p - target_ip (no password in argv)
    Vault-->>RDP: Write password once to stdin and close pipe
```

---

## Repository Layout & Module Explanations

| File | Responsibility |
| :--- | :--- |
| `remote_access.sh` | Idempotent Bash script that provisions `/srv/samba/BionicShare`, creates the `bionicshare` group & non-login user, hardens `/etc/samba/smb.conf`, configures UFW if active, and restarts `smbd`. |
| `install_kali.sh` | Convenience installer for Kali/Debian APT dependencies (`samba`, `nmap`, `arp-scan`, `fping`, `rdesktop`, `python3-tk`, `python3-cryptography`, `policykit-1`). |
| `app.py` | Entrypoint that launches the Tkinter graphical interface (`python3 app.py`). |
| `bionic_remote/config.py` | Path resolution (`~/.local/share/bionic_remote` at `0700`), POSIX permission helpers (`0600`), and strict regex / RFC1918 private-network validators. |
| `bionic_remote/security.py` | Password strength checks, memory-hard `scrypt` hashing (`hmac.compare_digest` verification), and `VaultCrypto` envelope encryption (`AES-256-GCM` primary, OpenSSL `AES-256-CBC + HMAC-SHA256` fallback). |
| `bionic_remote/storage.py` | Thread-safe SQLite store managing users, account lockouts, RBAC (`admin` / `operator`), `user_device_acl`, and encrypted `rdp_profiles`. |
| `bionic_remote/scanner.py` | Real-time threaded LAN discovery (`NmapOutputParser`, `arp-scan`, `fping`) with `/proc/net/arp` MAC enrichment, reverse DNS, and bounded TCP `3389`/`445` availability probes. |
| `bionic_remote/rdp_manager.py` | Validates host/port/ACL, constructs hardened `rdesktop` argument lists (`shell=False`, `-p -`), feeds decrypted secrets via `stdin`, and tracks running sessions. |
| `bionic_remote/samba_bridge.py` | Checks `smbd` status and `testparm` output, runs safe `--dry-run` previews, and invokes `remote_access.sh` via `pkexec` with `--password-stdin`. |
| `bionic_remote/audit.py` | Writes tamper-resistant newline-delimited JSON audit logs with automatic secret redaction. |
| `bionic_remote/gui.py` | Full dark-themed `ttk` interface with initial admin bootstrap, idle auto-lock, and four operational tabs. |
| `tests/test_suite.py` | Automated `unittest` suite covering validators, `scrypt`/AEAD crypto, RBAC/ACLs, scanner parsers, `rdesktop` stdin isolation, and GUI smoke tests. |

---

## Quick Start on Kali Linux

### 1. Clone and Install Dependencies

```bash
git clone https://github.com/Saura0S/saura-rdp.git
cd saura-rdp
chmod +x install_kali.sh remote_access.sh app.py
sudo ./install_kali.sh
```

Or install packages manually:

```bash
sudo apt-get update
sudo apt-get install -y \
    samba samba-common-bin \
    nmap arp-scan fping \
    rdesktop \
    python3-tk python3-cryptography policykit-1
```

### 2. Verify Everything Locally Before Changing System Files

```bash
python3 -m unittest discover -s tests -v
./remote_access.sh --dry-run
```

---

## 1. Samba BionicShare Setup (`remote_access.sh`)

### Command-Line Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| *(no action flag)* | Creates share directory, system group/user, hardened `smb.conf`, firewall rule, and restarts `smbd`. | Setup mode |
| `--share-dir PATH` | Absolute local path for the shared directory. | `/srv/samba/BionicShare` |
| `--user USERNAME` | Dedicated non-login Samba username. | `bionicuser` |
| `--group GROUPNAME` | Dedicated system group owning the share. | `bionicshare` |
| `--allow-cidr CIDR` | Private LAN CIDR permitted in `hosts allow`. | Auto-detected LAN subnet |
| `--read-only` | Exposes `BionicShare` as read-only (`2750` perms). | Read/write (`no`, `2770`) |
| `--install-deps` | Installs `samba` and `samba-common-bin` if missing. | `false` |
| `--password-stdin` | Reads Samba password from `stdin` (used by automation/GUI). | Interactive `read -rs` prompt |
| `--dry-run` | Prints every planned action without touching system files. | `false` |
| `--status` | Shows `smbd` state, share permissions, and `[BionicShare]` config. | — |
| `--disable` | Safely removes `[BionicShare]` from `smb.conf` and reloads `smbd`. | — |

### Common Examples

```bash
# Preview changes safely
./remote_access.sh --dry-run

# Interactive setup (prompts silently for a 10+ char password)
sudo ./remote_access.sh

# Explicit private subnet and custom user
sudo ./remote_access.sh --share-dir /srv/samba/BionicShare --user labuser --allow-cidr 192.168.56.0/24

# Inspect active status or disable the share later
./remote_access.sh --status
sudo ./remote_access.sh --disable
```

### Connecting to `BionicShare` from Another Lab Machine

- **From Linux (`smbclient`):**
  ```bash
  smbclient //192.168.56.10/BionicShare -U bionicuser -m SMB3
  ```
- **From Windows File Explorer:**
  Open `\\<KALI-IP>\BionicShare` and authenticate with `bionicuser` and the configured Samba password (Windows 10/11 automatically negotiates SMB3 encryption).

---

## 2. GUI Console Walkthrough (`app.py`)

Launch the GUI with:

```bash
python3 app.py
```

1. **Initial Setup / Sign In**:
   - On first launch, acknowledge the Authorized Educational & Lab Use Policy and create the initial `admin` account (`>= 10` characters mixing 3+ character classes).
   - A 256-bit Vault Master Key is generated and wrapped using `scrypt` + `AES-256-GCM`.
2. **Tab 1 — LAN Discovery & `rdesktop`**:
   - Pick an auto-detected private subnet, select `nmap`, `arp-scan`, or `fping`, optionally enable **Check RDP(3389)/SMB(445)**, and click **Start Scan**.
   - Select any discovered row to auto-fill target details, pick a saved encrypted Vault profile or enter one-time credentials, and click **Connect with rdesktop**.
3. **Tab 2 — Users, ACL & Vault**:
   - **Admins** can create `operator` or `admin` users, reset passwords (automatically re-wrapping the Vault Key), enable/disable accounts, grant/revoke per-IP Device ACLs, and save encrypted RDP profiles.
   - **Operators** run in least-privilege mode: they only see profiles and connect to IP addresses explicitly granted to them in the ACL.
4. **Tab 3 — BionicShare (SMB3)**:
   - View live `smbd` and `testparm` status, preview `remote_access.sh --dry-run`, or apply setup via PolicyKit (`pkexec`).
5. **Tab 4 — Security & Audit Log**:
   - Inspect active security controls and filter real-time audit events (`AUTH_LOGIN`, `AUTH_FAIL`, `LAN_SCAN_START`, `VAULT_PROFILE_UNLOCK`, `RDP_SESSION_START`, `ACL_GRANT`).

---

## 3. Standalone CLI Scanner

You can also run the bounded LAN discovery module directly from the terminal:

```bash
python3 -m bionic_remote.scanner --engine nmap --cidr 192.168.56.0/24 --check-services
```

---

## Security & Safety Design

- **Private-Network Guardrails**: Both `scanner.py` and `rdp_manager.py` parse target IPs/CIDRs with `ipaddress` and block public IPv4 addresses, multicast, `0.0.0.0/0`, and ranges exceeding 4,096 addresses.
- **No Plaintext Password Leaks**: `rdesktop` is invoked with `-p -` and receives the decrypted password over `stdin` right before closing the pipe, keeping passwords out of `ps aux` and `/proc/<pid>/cmdline`.
- **Authenticated Encryption at Rest**: RDP passwords are encrypted with `AES-256-GCM` and bound via Associated Authenticated Data (`rdp-profile:<name>|<host>|<port>|<user>`) to prevent ciphertext tampering or swapping across targets.
- **Brute-Force & Idle Protection**: Five consecutive failed logins lock the account for 60 seconds; idle sessions automatically clear the in-memory Vault Master Key and lock the UI after 15 minutes.
- **Command-Injection Prevention**: All subprocess calls use `shell=False` with strict regex/type validation on usernames, interfaces, ports, resolutions, and paths.

---

## Troubleshooting FAQ

- **`arp-scan` reports permission denied (`pcap` / root required):**
  `arp-scan` transmits raw Layer-2 ARP frames. Use `nmap` or `fping` for unprivileged discovery, or run the app with appropriate capabilities / `sudo` in your lab VM.
- **`rdesktop` disconnects against Windows 10/11 with CredSSP / NLA errors:**
  Older `rdesktop` builds may reject strict Network Level Authentication (NLA) on modern Windows targets. For lab VMs on an isolated Host-Only network, either allow TLS RDP security in the lab VM's Remote Desktop settings or install `freerdp2-x11` (`xfreerdp`) if NLA is mandatory.
- **Missing `python3-cryptography` or `python3-tk` error on startup:**
  Run `sudo apt-get install -y python3-tk python3-cryptography` (or `sudo ./install_kali.sh`).
- **Cannot reach `BionicShare` from another host on the LAN:**
  Run `./remote_access.sh --status` to confirm `smbd` is `active`, verify your LAN CIDR matches `hosts allow`, and verify TCP port `445` is open in UFW for your local subnet.

---

## Documentation & Testing

- [Architecture & Cryptographic Deep Dive](docs/ARCHITECTURE.md)
- [Cyberstudies Two-VM Lab Guide](docs/LAB_GUIDE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [MIT License](LICENSE)

Run the full test suite:

```bash
python3 -m unittest discover -s tests -v
```
