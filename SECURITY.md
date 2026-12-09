# Security Policy

## Authorized Use Scope

**BionicRemote Suite** is intended solely for educational cyberstudies, local lab administration, and networks where the operator has explicit ownership or written authorization.

Built-in technical safeguards include:
- **RFC1918 / Local Network Enforcement:** Scanning and remote desktop connections refuse public IPv4 targets, multicast ranges, and subnets exceeding 4,096 addresses.
- **Transport Encryption:** Samba configuration enforces `SMB3`, `smb encrypt = required`, and `server signing = mandatory`; `rdesktop` never disables session encryption.
- **Secret Handling:** Passwords are never accepted as CLI flags in `remote_access.sh` or `rdesktop` (`-p -` via `stdin`), and audit logs redact secret keys automatically.
- **At-Rest Protection:** Passwords use salted `scrypt` hashes and RDP credentials use `AES-256-GCM` envelope encryption with `0600` database/log permissions on POSIX systems.

## Reporting a Vulnerability

If you discover a security bug (for example, an input validation bypass, ACL enforcement gap, or credential exposure):

1. **Do not** open a public issue with exploit details against external targets.
2. Open a private security advisory in GitHub (`Security` -> `Advisories`) or contact the repository owner (`Saura0S`) directly with steps to reproduce and a minimal test case.
3. Include Python version, OS/Kali version, and relevant sanitized logs.
