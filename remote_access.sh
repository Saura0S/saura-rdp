#!/usr/bin/env bash
# ==============================================================================
# remote_access.sh - Automated & Hardened Samba ("BionicShare") Setup Utility
# ==============================================================================
# Purpose : Safely creates a local shared folder and configures Samba to expose
#           it as "BionicShare" for authorized local lab / cyberstudies use.
# Safety  :
#   - Enforces SMB3+, mandatory signing, and required SMB encryption.
#   - Disables anonymous/guest access ("map to guest = Never", "guest ok = no").
#   - Restricts access to a dedicated system group and private LAN CIDR only.
#   - Never accepts plaintext passwords via command-line arguments.
#   - Backs up /etc/samba/smb.conf before modifications and validates with testparm.
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME
readonly SHARE_NAME="BionicShare"
readonly DEFAULT_SHARE_DIR="/srv/samba/BionicShare"
readonly DEFAULT_GROUP="bionicshare"
readonly DEFAULT_USER="bionicuser"
readonly SMB_CONF="/etc/samba/smb.conf"

SHARE_DIR="$DEFAULT_SHARE_DIR"
SAMBA_GROUP="$DEFAULT_GROUP"
SAMBA_USER="$DEFAULT_USER"
ALLOW_CIDR=""
READ_ONLY="no"
DRY_RUN=false
INSTALL_DEPS=false
PASSWORD_STDIN=false
ACTION="setup"

log_info()  { printf '[INFO]  %s\n' "$*"; }
log_warn()  { printf '[WARN]  %s\n' "$*" >&2; }
log_error() { printf '[ERROR] %s\n' "$*" >&2; }

usage() {
    cat <<EOF
Usage: sudo ./${SCRIPT_NAME} [OPTIONS]

Automates secure Samba setup for the "${SHARE_NAME}" share on Kali/Debian Linux.

Actions:
  (default)             Create share directory, hardened Samba config, and user
  --status              Show current Samba service, share folder, and config status
  --disable             Remove the ${SHARE_NAME} section and stop/reload Samba safely

Options:
  --share-dir PATH      Directory to share (default: ${DEFAULT_SHARE_DIR})
  --user USERNAME       Dedicated Samba username (default: ${DEFAULT_USER})
  --group GROUPNAME     Dedicated system group (default: ${DEFAULT_GROUP})
  --allow-cidr CIDR     Private LAN CIDR allowed in hosts allow (auto-detected if omitted)
  --read-only           Mount share as read-only (default: read/write for valid users)
  --install-deps        Install samba and samba-common-bin via apt if missing
  --password-stdin      Read Samba user password (single line) from stdin
  --dry-run             Preview planned changes without modifying system files
  -h, --help            Show this help message and exit

Security Notes:
  * Passwords are NEVER accepted on the CLI to avoid exposure in process listings.
  * Only private/local CIDRs (RFC1918/loopback) are permitted for hosts allow.
  * SMB3 encryption ("smb encrypt = required") and signing are enforced.
EOF
}

require_root() {
    if [[ "$DRY_RUN" == true ]]; then
        return 0
    fi
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_error "This action requires root privileges. Run with: sudo ./${SCRIPT_NAME}"
        exit 1
    fi
}

validate_identifier() {
    local val="$1"
    local label="$2"
    if [[ ! "$val" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
        log_error "Invalid ${label} '${val}'. Must match ^[a-z_][a-z0-9_-]{0,31}$."
        exit 1
    fi
}

validate_share_dir() {
    local dir="$1"
    if [[ ! "$dir" =~ ^/[a-zA-Z0-9._/-]+$ ]]; then
        log_error "Invalid share directory '${dir}'. Use a clean absolute path."
        exit 1
    fi
    case "$dir" in
        /|/bin|/boot|/dev|/etc|/lib|/lib64|/proc|/root|/run|/sbin|/sys|/usr|/var)
            log_error "Refusing to use sensitive system directory '${dir}' as share root."
            exit 1
            ;;
    esac
}

detect_local_cidr() {
    if ! command -v ip >/dev/null 2>&1; then
        printf '127.0.0.1\n'
        return 0
    fi

    local default_iface addr_cidr
    default_iface="$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}' || true)"
    if [[ -n "$default_iface" ]]; then
        addr_cidr="$(ip -o -4 addr show dev "$default_iface" scope global 2>/dev/null | awk '{print $4; exit}' || true)"
    fi
    if [[ -z "${addr_cidr:-}" ]]; then
        addr_cidr="$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4; exit}' || true)"
    fi

    if [[ -z "${addr_cidr:-}" ]]; then
        printf '127.0.0.1\n'
        return 0
    fi

    if command -v python3 >/dev/null 2>&1; then
        python3 - "$addr_cidr" <<'PY'
import ipaddress, sys
iface = ipaddress.IPv4Interface(sys.argv[1])
print(str(iface.network))
PY
    else
        printf '%s\n' "$addr_cidr"
    fi
}

validate_private_cidr() {
    local cidr="$1"
    if [[ "$cidr" == "127.0.0.1" ]]; then
        printf '127.0.0.1\n'
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$cidr" <<'PY'
import ipaddress, sys
try:
    net = ipaddress.IPv4Network(sys.argv[1], strict=False)
except ValueError as exc:
    print(f"INVALID:{exc}", file=sys.stderr)
    sys.exit(1)
if not (net.is_private or net.is_loopback or net.is_link_local):
    print(f"NON_PRIVATE:{net}", file=sys.stderr)
    sys.exit(2)
if net.prefixlen < 16 and not net.is_loopback:
    print(f"TOO_BROAD:{net}", file=sys.stderr)
    sys.exit(3)
print(str(net))
PY
    else
        if [[ ! "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]]; then
            log_error "Invalid CIDR format: '${cidr}'"
            exit 1
        fi
        printf '%s\n' "$cidr"
    fi
}

ensure_dependencies() {
    local missing=()
    command -v smbd >/dev/null 2>&1 || missing+=("samba")
    command -v smbpasswd >/dev/null 2>&1 || missing+=("samba-common-bin")
    command -v testparm >/dev/null 2>&1 || missing+=("samba-common-bin")

    if [[ ${#missing[@]} -eq 0 ]]; then
        log_info "Required Samba binaries detected."
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Missing packages detected (${missing[*]}). Would require installation."
        return 0
    fi

    if [[ "$INSTALL_DEPS" == true ]]; then
        log_info "Installing missing Samba packages: ${missing[*]}"
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}"
    else
        log_error "Missing packages: ${missing[*]}. Install them with:"
        log_error "  sudo apt-get update && sudo apt-get install -y samba samba-common-bin"
        log_error "Or re-run with --install-deps."
        exit 1
    fi
}

ensure_group_and_user() {
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would ensure group '${SAMBA_GROUP}' and non-login user '${SAMBA_USER}'."
        return 0
    fi

    if ! getent group "$SAMBA_GROUP" >/dev/null 2>&1; then
        groupadd --system "$SAMBA_GROUP"
        log_info "Created system group '${SAMBA_GROUP}'."
    else
        log_info "Group '${SAMBA_GROUP}' already exists."
    fi

    if ! id -u "$SAMBA_USER" >/dev/null 2>&1; then
        local nologin_shell="/usr/sbin/nologin"
        [[ -x "$nologin_shell" ]] || nologin_shell="/bin/false"
        useradd --system --no-create-home --shell "$nologin_shell" -g "$SAMBA_GROUP" "$SAMBA_USER"
        log_info "Created non-interactive system user '${SAMBA_USER}' in group '${SAMBA_GROUP}'."
    else
        usermod -aG "$SAMBA_GROUP" "$SAMBA_USER"
        log_info "Ensured existing user '${SAMBA_USER}' belongs to group '${SAMBA_GROUP}'."
    fi
}

set_samba_password() {
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would configure encrypted Samba password for '${SAMBA_USER}' via smbpasswd."
        return 0
    fi

    local pass1="" pass2=""
    if [[ "$PASSWORD_STDIN" == true ]]; then
        IFS= read -r pass1 || true
        pass2="$pass1"
    else
        if [[ ! -t 0 ]]; then
            log_error "Interactive TTY unavailable. Use --password-stdin to provide Samba password securely."
            exit 1
        fi
        printf 'Enter Samba password for %s (min 10 chars): ' "$SAMBA_USER" >&2
        IFS= read -rs pass1
        printf '\nConfirm Samba password for %s: ' "$SAMBA_USER" >&2
        IFS= read -rs pass2
        printf '\n' >&2
    fi

    if [[ "$pass1" != "$pass2" ]]; then
        log_error "Passwords do not match."
        exit 1
    fi
    if [[ ${#pass1} -lt 10 ]]; then
        log_error "Password too short (${#pass1} chars). Minimum required length is 10 characters."
        exit 1
    fi

    printf '%s\n%s\n' "$pass1" "$pass1" | smbpasswd -s -a "$SAMBA_USER" >/dev/null
    smbpasswd -e "$SAMBA_USER" >/dev/null
    unset pass1 pass2
    log_info "Configured and enabled Samba authentication for '${SAMBA_USER}'."
}

setup_share_directory() {
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would create '${SHARE_DIR}', set owner root:${SAMBA_GROUP}, mode 2770."
        return 0
    fi

    mkdir -p "$SHARE_DIR"
    chown root:"$SAMBA_GROUP" "$SHARE_DIR"
    if [[ "$READ_ONLY" == "yes" ]]; then
        chmod 2750 "$SHARE_DIR"
    else
        chmod 2770 "$SHARE_DIR"
    fi
    log_info "Prepared share directory '${SHARE_DIR}' (owner=root:${SAMBA_GROUP})."
}

update_smb_conf() {
    local hosts_allow_val="127.0.0.1"
    if [[ "$ALLOW_CIDR" != "127.0.0.1" ]]; then
        hosts_allow_val="127.0.0.1 ${ALLOW_CIDR}"
    fi

    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would back up ${SMB_CONF} and write hardened [global] and [${SHARE_NAME}] config:"
        cat <<EOF
--- Planned [global] hardening ---
  server min protocol = SMB3
  server signing = mandatory
  smb encrypt = required
  map to guest = Never
  usershare allow guests = no
  restrict anonymous = 2
  ntlm auth = ntlmv2-only
  hosts allow = ${hosts_allow_val}
  hosts deny = 0.0.0.0/0

--- Planned [${SHARE_NAME}] section ---
[${SHARE_NAME}]
   comment = BionicShare Authorized Lab File Share
   path = ${SHARE_DIR}
   browseable = yes
   read only = ${READ_ONLY}
   guest ok = no
   valid users = @${SAMBA_GROUP}
   force group = ${SAMBA_GROUP}
   create mask = 0660
   directory mask = 2770
   smb encrypt = required
   hosts allow = ${hosts_allow_val}
   hosts deny = 0.0.0.0/0
EOF
        return 0
    fi

    if [[ -f "$SMB_CONF" ]]; then
        local backup_path
        backup_path="${SMB_CONF}.bak.$(date +%Y%m%d%H%M%S)"
        cp -p "$SMB_CONF" "$backup_path"
        log_info "Backed up existing configuration to '${backup_path}'."
    else
        touch "$SMB_CONF"
        chmod 0644 "$SMB_CONF"
    fi

    if command -v python3 >/dev/null 2>&1; then
        python3 - "$SMB_CONF" "$SHARE_NAME" "$SHARE_DIR" "$SAMBA_GROUP" "$READ_ONLY" "$hosts_allow_val" <<'PY'
import pathlib, re, sys

conf_path = pathlib.Path(sys.argv[1])
share_name = sys.argv[2]
share_dir = sys.argv[3]
samba_group = sys.argv[4]
read_only = sys.argv[5]
hosts_allow = sys.argv[6]

raw = conf_path.read_text(encoding="utf-8", errors="replace")
lines = raw.splitlines()

global_directives = {
    "server min protocol": "SMB3",
    "server signing": "mandatory",
    "smb encrypt": "required",
    "map to guest": "Never",
    "usershare allow guests": "no",
    "restrict anonymous": "2",
    "ntlm auth": "ntlmv2-only",
    "hosts allow": hosts_allow,
    "hosts deny": "0.0.0.0/0",
}

share_block = [
    f"[{share_name}]",
    "   comment = BionicShare Authorized Lab File Share",
    f"   path = {share_dir}",
    "   browseable = yes",
    f"   read only = {read_only}",
    "   guest ok = no",
    f"   valid users = @{samba_group}",
    f"   force group = {samba_group}",
    "   create mask = 0660",
    "   directory mask = 2770",
    "   smb encrypt = required",
    f"   hosts allow = {hosts_allow}",
    "   hosts deny = 0.0.0.0/0",
]

section_re = re.compile(r"^\s*\[([^\]]+)\]\s*$")
kv_re = re.compile(r"^\s*([^#;=\s][^=]*?)\s*=\s*(.*)$")

# First strip existing [share_name] section if present
filtered = []
skip_section = False
for line in lines:
    m = section_re.match(line)
    if m:
        sec = m.group(1).strip()
        skip_section = (sec.lower() == share_name.lower())
        if not skip_section:
            filtered.append(line)
        continue
    if not skip_section:
        filtered.append(line)

# Ensure [global] exists and update security keys in place
has_global = any(section_re.match(l) and section_re.match(l).group(1).strip().lower() == "global" for l in filtered)
if not has_global:
    filtered = ["[global]"] + filtered

out = []
in_global = False
seen_keys = set()

def flush_missing_global():
    for k, v in global_directives.items():
        if k not in seen_keys:
            out.append(f"   {k} = {v}")
            seen_keys.add(k)

for line in filtered:
    m = section_re.match(line)
    if m:
        if in_global:
            flush_missing_global()
        sec = m.group(1).strip().lower()
        in_global = (sec == "global")
        out.append(line)
        continue
    if in_global:
        km = kv_re.match(line)
        if km:
            norm_key = " ".join(km.group(1).lower().split())
            if norm_key in global_directives:
                if norm_key not in seen_keys:
                    out.append(f"   {norm_key} = {global_directives[norm_key]}")
                    seen_keys.add(norm_key)
                continue
    out.append(line)

if in_global:
    flush_missing_global()

while out and out[-1].strip() == "":
    out.pop()
out.append("")
out.extend(share_block)
out.append("")

conf_path.write_text("\n".join(out), encoding="utf-8")
PY
    else
        log_error "python3 is required to safely update ${SMB_CONF}."
        exit 1
    fi

    log_info "Validating Samba configuration with testparm..."
    if ! testparm -s "$SMB_CONF" >/dev/null 2>&1; then
        log_error "testparm validation failed! Inspect ${SMB_CONF} or restore the backup."
        exit 1
    fi
    log_info "Samba configuration syntax validated successfully."
}

configure_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then
        return 0
    fi
    if ! ufw status 2>/dev/null | grep -qi "Status: active"; then
        log_info "UFW is inactive; skipping firewall rule creation."
        return 0
    fi
    if [[ "$ALLOW_CIDR" == "127.0.0.1" ]]; then
        return 0
    fi
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would allow TCP/445 from ${ALLOW_CIDR} in UFW."
        return 0
    fi
    ufw allow from "$ALLOW_CIDR" to any port 445 proto tcp comment "BionicShare LAN SMB3" >/dev/null
    log_info "Added UFW rule allowing TCP/445 only from ${ALLOW_CIDR}."
}

restart_samba() {
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would enable and restart smbd service."
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable smbd >/dev/null 2>&1 || true
        systemctl restart smbd
        log_info "Samba daemon (smbd) restarted and enabled."
    elif command -v service >/dev/null 2>&1; then
        service smbd restart
        log_info "Samba daemon (smbd) restarted via service."
    else
        log_warn "Neither systemctl nor service found; start smbd manually."
    fi
}

show_status() {
    printf '=== BionicShare Status ===\n'
    printf 'Share Name      : %s\n' "$SHARE_NAME"
    printf 'Share Directory : %s (%s)\n' "$SHARE_DIR" "$([[ -d "$SHARE_DIR" ]] && stat -c '%A %U:%G' "$SHARE_DIR" 2>/dev/null || echo 'missing')"
    printf 'Samba Config    : %s\n' "$SMB_CONF"
    if command -v systemctl >/dev/null 2>&1; then
        printf 'smbd Service    : %s\n' "$(systemctl is-active smbd 2>/dev/null || echo 'inactive')"
    fi
    if [[ -f "$SMB_CONF" ]] && command -v testparm >/dev/null 2>&1; then
        if grep -qi "^\[${SHARE_NAME}\]" "$SMB_CONF"; then
            printf 'Configured      : yes\n'
            testparm -s --section-name="$SHARE_NAME" "$SMB_CONF" 2>/dev/null || true
        else
            printf 'Configured      : no ([%s] section not present)\n' "$SHARE_NAME"
        fi
    fi
}

disable_share() {
    require_root
    if [[ "$DRY_RUN" == true ]]; then
        log_info "[DRY-RUN] Would remove [${SHARE_NAME}] from ${SMB_CONF} and reload smbd."
        return 0
    fi
    if [[ -f "$SMB_CONF" ]] && command -v python3 >/dev/null 2>&1; then
        cp -p "$SMB_CONF" "${SMB_CONF}.bak.$(date +%Y%m%d%H%M%S)"
        python3 - "$SMB_CONF" "$SHARE_NAME" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
target = sys.argv[2].lower()
section_re = re.compile(r"^\s*\[([^\]]+)\]\s*$")
out = []
skip = False
for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
    m = section_re.match(line)
    if m:
        skip = (m.group(1).strip().lower() == target)
        if not skip:
            out.append(line)
        continue
    if not skip:
        out.append(line)
p.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
PY
        testparm -s "$SMB_CONF" >/dev/null
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet smbd; then
            systemctl reload smbd || systemctl restart smbd
        fi
        log_info "Removed [${SHARE_NAME}] section from ${SMB_CONF}. Share directory '${SHARE_DIR}' was preserved."
    else
        log_warn "${SMB_CONF} not found or python3 missing; nothing modified."
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --share-dir)
                [[ $# -ge 2 ]] || { log_error "--share-dir requires a path"; exit 1; }
                SHARE_DIR="$2"; shift 2 ;;
            --user)
                [[ $# -ge 2 ]] || { log_error "--user requires a username"; exit 1; }
                SAMBA_USER="$2"; shift 2 ;;
            --group)
                [[ $# -ge 2 ]] || { log_error "--group requires a group name"; exit 1; }
                SAMBA_GROUP="$2"; shift 2 ;;
            --allow-cidr)
                [[ $# -ge 2 ]] || { log_error "--allow-cidr requires a CIDR"; exit 1; }
                ALLOW_CIDR="$2"; shift 2 ;;
            --read-only)
                READ_ONLY="yes"; shift ;;
            --install-deps)
                INSTALL_DEPS=true; shift ;;
            --password-stdin)
                PASSWORD_STDIN=true; shift ;;
            --dry-run)
                DRY_RUN=true; shift ;;
            --status)
                ACTION="status"; shift ;;
            --disable)
                ACTION="disable"; shift ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_error "Unknown argument: $1"
                usage
                exit 1 ;;
        esac
    done
}

main() {
    parse_args "$@"

    if [[ "$ACTION" == "status" ]]; then
        show_status
        exit 0
    fi

    if [[ "$ACTION" == "disable" ]]; then
        disable_share
        exit 0
    fi

    require_root
    validate_share_dir "$SHARE_DIR"
    validate_identifier "$SAMBA_GROUP" "group name"
    validate_identifier "$SAMBA_USER" "username"

    if [[ -z "$ALLOW_CIDR" ]]; then
        ALLOW_CIDR="$(detect_local_cidr)"
        log_info "Auto-detected private LAN subnet: ${ALLOW_CIDR}"
    fi
    ALLOW_CIDR="$(validate_private_cidr "$ALLOW_CIDR")"

    ensure_dependencies
    ensure_group_and_user
    set_samba_password
    setup_share_directory
    update_smb_conf
    configure_firewall
    restart_samba

    printf '\n=== %s Setup Complete ===\n' "$SHARE_NAME"
    printf 'Share Name   : %s\n' "$SHARE_NAME"
    printf 'Local Path   : %s\n' "$SHARE_DIR"
    printf 'Allowed CIDR : %s\n' "$ALLOW_CIDR"
    printf 'Samba User   : %s (group: %s)\n' "$SAMBA_USER" "$SAMBA_GROUP"
    printf 'Security     : SMB3+, mandatory signing, smb encrypt=required, guest disabled\n'
}

main "$@"
