# Cyberstudies Lab Walkthrough

This guide walks through testing **BionicRemote Suite** safely in an isolated two-VM lab (for example, VirtualBox or VMware on a Host-Only subnet such as `192.168.56.0/24`).

---

## Lab Topology Example

- **VM 1 (Control Node — Kali Linux):** `192.168.56.10/24`
- **VM 2 (Target Node — Windows 10/11 Lab VM or Linux + `xrdp`):** `192.168.56.20/24`

---

## Exercise 1: Dry-Run & Configure `BionicShare`

1. On Kali Linux, inspect the planned Samba configuration without root changes:
   ```bash
   ./remote_access.sh --dry-run --allow-cidr 192.168.56.0/24
   ```
2. Apply the setup:
   ```bash
   sudo ./remote_access.sh --allow-cidr 192.168.56.0/24
   ```
3. Verify Samba configuration and encryption settings:
   ```bash
   ./remote_access.sh --status
   sudo testparm -s
   ```
4. From VM 2 (or locally from Kali), test authenticated SMB3 access and confirm guest access fails:
   ```bash
   # Should fail (guest disabled)
   smbclient //192.168.56.10/BionicShare -N

   # Should succeed using SMB3 encryption
   smbclient //192.168.56.10/BionicShare -U bionicuser -m SMB3
   ```
   While connected, inspect active encrypted sessions on Kali with `sudo smbstatus`.

---

## Exercise 2: Real-Time LAN Discovery Comparison

1. Launch `python3 app.py`.
2. Create your initial `admin` account and acknowledge the Authorized Educational & Lab Use Policy.
3. On **LAN Discovery & rdesktop**, select `192.168.56.0/24` and compare the three discovery engines:
   - `nmap` (`nmap -sn`) — fast ICMP/ARP/TCP discovery with latency reporting.
   - `fping` (`fping -a -q -g`) — parallel ICMP discovery enriched with `/proc/net/arp` MAC addresses.
   - `arp-scan` (requires root / `CAP_NET_RAW`) — Layer-2 ARP discovery with IEEE OUI hardware vendors.
4. Enable **Check RDP(3389)/SMB(445)** to observe live port readiness tags appearing next to `192.168.56.20`.

---

## Exercise 3: Encrypted Vault, RBAC & `rdesktop` Isolation

1. In **Users, ACL & Vault**, click **Add / Update Encrypted Profile** to store credentials for `192.168.56.20`.
2. Create an `operator` user named `labstudent`.
3. Click **Switch User**, log in as `labstudent`, and attempt to view profiles or connect to `192.168.56.20`:
   - Confirm access is denied by default (`ACL Access = Restricted`).
4. Switch back to `admin`, grant `labstudent -> 192.168.56.20` in the ACL panel, then log back in as `labstudent` and connect via `rdesktop`.
5. While `rdesktop` is running, verify in a separate Kali terminal that no password appears in process arguments:
   ```bash
   ps aux | grep rdesktop
   ```
6. Open **Security & Audit Log** to review recorded login, scan, ACL grant, vault unlock, and RDP session events.
