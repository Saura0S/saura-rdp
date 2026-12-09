"""Tkinter (ttk) GUI for BionicRemote: LAN discovery, rdesktop control, RBAC vault, and BionicShare."""

from __future__ import annotations

import json
import threading
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from .config import (
    ALLOWED_ROLES,
    ALLOWED_SCAN_ENGINES,
    APP_NAME,
    DEFAULT_IDLE_LOCK_MINUTES,
    DEFAULT_SHARE_DIR,
    validate_private_cidr,
)
from .rdp_manager import RDPManager, RDPSession
from .samba_bridge import (
    inspect_bionic_share,
    run_remote_access_dry_run,
    run_remote_access_elevated,
)
from .scanner import DiscoveredDevice, NetworkScanner, detect_local_networks
from .security import CryptoDependencyError, SecurityError
from .storage import (
    AppUser,
    AuthenticationError,
    AuthorizationError,
    RDPProfile,
    VaultStorage,
)

PALETTE = {
    "bg": "#0f172a",
    "surface": "#1e293b",
    "surface_alt": "#263348",
    "fg": "#f1f5f9",
    "muted": "#94a3b8",
    "accent": "#38bdf8",
    "accent_dark": "#0284c7",
    "success": "#22c55e",
    "warning": "#f59e0b",
    "danger": "#ef4444",
    "border": "#334155",
}


def _configure_theme(root: tk.Misc) -> None:
    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure(".", background=PALETTE["bg"], foreground=PALETTE["fg"], font=("Segoe UI", 10))
    style.configure("TFrame", background=PALETTE["bg"])
    style.configure("Card.TFrame", background=PALETTE["surface"], relief="flat")
    style.configure("TLabel", background=PALETTE["bg"], foreground=PALETTE["fg"])
    style.configure("Card.TLabel", background=PALETTE["surface"], foreground=PALETTE["fg"])
    style.configure("Muted.TLabel", background=PALETTE["bg"], foreground=PALETTE["muted"], font=("Segoe UI", 9))
    style.configure(
        "CardMuted.TLabel", background=PALETTE["surface"], foreground=PALETTE["muted"], font=("Segoe UI", 9)
    )
    style.configure(
        "Header.TLabel", background=PALETTE["surface"], foreground=PALETTE["accent"], font=("Segoe UI", 13, "bold")
    )
    style.configure("TLabelframe", background=PALETTE["surface"], foreground=PALETTE["accent"])
    style.configure(
        "TLabelframe.Label", background=PALETTE["surface"], foreground=PALETTE["accent"], font=("Segoe UI", 10, "bold")
    )

    style.configure(
        "TButton",
        background=PALETTE["surface_alt"],
        foreground=PALETTE["fg"],
        padding=(10, 5),
        borderwidth=1,
    )
    style.map("TButton", background=[("active", PALETTE["border"])])

    style.configure(
        "Accent.TButton",
        background=PALETTE["accent_dark"],
        foreground="#ffffff",
        padding=(12, 6),
        font=("Segoe UI", 10, "bold"),
    )
    style.map("Accent.TButton", background=[("active", PALETTE["accent"])])

    style.configure(
        "Danger.TButton",
        background="#991b1b",
        foreground="#ffffff",
        padding=(10, 5),
    )
    style.map("Danger.TButton", background=[("active", PALETTE["danger"])])

    style.configure(
        "TEntry",
        fieldbackground="#0b1220",
        foreground=PALETTE["fg"],
        insertcolor=PALETTE["fg"],
        padding=4,
    )
    style.configure(
        "TCombobox",
        fieldbackground="#0b1220",
        background=PALETTE["surface_alt"],
        foreground=PALETTE["fg"],
        arrowcolor=PALETTE["fg"],
    )
    style.configure("TCheckbutton", background=PALETTE["surface"], foreground=PALETTE["fg"])
    style.configure("TRadiobutton", background=PALETTE["surface"], foreground=PALETTE["fg"])
    style.configure("TNotebook", background=PALETTE["bg"], borderwidth=0)
    style.configure(
        "TNotebook.Tab",
        background=PALETTE["surface"],
        foreground=PALETTE["muted"],
        padding=(14, 7),
        font=("Segoe UI", 10, "bold"),
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", PALETTE["surface_alt"])],
        foreground=[("selected", PALETTE["accent"])],
    )
    style.configure(
        "Treeview",
        background="#0b1220",
        fieldbackground="#0b1220",
        foreground=PALETTE["fg"],
        rowheight=26,
        borderwidth=0,
    )
    style.configure(
        "Treeview.Heading",
        background=PALETTE["surface_alt"],
        foreground=PALETTE["accent"],
        font=("Segoe UI", 9, "bold"),
    )
    style.map("Treeview", background=[("selected", PALETTE["accent_dark"])])


class AuthDialog(tk.Toplevel):
    """Modal login or first-run administrator setup dialog with authorization notice."""

    def __init__(self, parent: tk.Misc, storage: VaultStorage, *, lock_mode: bool = False) -> None:
        super().__init__(parent)
        self.storage = storage
        self.lock_mode = lock_mode
        self.is_bootstrap = not storage.has_any_users()
        self.result: tuple[AppUser, bytes] | None = None

        self.title(
            f"{APP_NAME} - Initial Admin Setup"
            if self.is_bootstrap
            else f"{APP_NAME} - Session Locked" if lock_mode else f"{APP_NAME} - Sign In"
        )
        self.configure(background=PALETTE["bg"])
        self.resizable(False, False)
        if parent.winfo_viewable():
            self.transient(parent)
            self.grab_set()
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        frame = ttk.Frame(self, padding=18, style="Card.TFrame")
        frame.pack(fill="both", expand=True)

        title = (
            "Create Initial Administrator & Vault Key"
            if self.is_bootstrap
            else "Unlock BionicRemote Session" if lock_mode else "Sign In to BionicRemote"
        )
        ttk.Label(frame, text=title, style="Header.TLabel").pack(anchor="w", pady=(0, 8))

        notice = (
            "Authorized Educational & Lab Use Policy:\n"
            "• Operate strictly on local networks and devices you own or have explicit permission to administer.\n"
            "• Network discovery is capped to private RFC1918/local subnets and all actions are audit-logged."
        )
        ttk.Label(frame, text=notice, style="CardMuted.TLabel", wraplength=430, justify="left").pack(
            anchor="w", pady=(0, 10)
        )

        self.ack_var = tk.BooleanVar(value=lock_mode)
        if not lock_mode:
            ttk.Checkbutton(
                frame,
                text="I confirm I am using this tool only on authorized lab devices.",
                variable=self.ack_var,
            ).pack(anchor="w", pady=(0, 10))

        form = ttk.Frame(frame, style="Card.TFrame")
        form.pack(fill="x", pady=4)

        ttk.Label(form, text="Username:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        self.username_var = tk.StringVar(value="admin" if self.is_bootstrap else "")
        self.user_entry = ttk.Entry(form, textvariable=self.username_var, width=32)
        self.user_entry.grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=4)

        ttk.Label(form, text="Password:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        self.password_var = tk.StringVar()
        self.pass_entry = ttk.Entry(form, textvariable=self.password_var, show="*", width=32)
        self.pass_entry.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=4)

        self.confirm_var = tk.StringVar()
        if self.is_bootstrap:
            ttk.Label(form, text="Confirm Password:", style="Card.TLabel").grid(
                row=2, column=0, sticky="w", pady=4
            )
            self.confirm_entry = ttk.Entry(form, textvariable=self.confirm_var, show="*", width=32)
            self.confirm_entry.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=4)
            ttk.Label(
                frame,
                text="Password policy: >= 10 chars, mixing 3+ of upper, lower, digits, symbols.",
                style="CardMuted.TLabel",
            ).pack(anchor="w", pady=(4, 0))

        self.error_var = tk.StringVar()
        ttk.Label(
            frame,
            textvariable=self.error_var,
            background=PALETTE["surface"],
            foreground=PALETTE["danger"],
            wraplength=420,
        ).pack(anchor="w", pady=(8, 6))

        btns = ttk.Frame(frame, style="Card.TFrame")
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="Exit", command=self._on_cancel).pack(side="right", padx=(8, 0))
        ttk.Button(
            btns,
            text="Initialize Vault" if self.is_bootstrap else "Unlock / Sign In",
            style="Accent.TButton",
            command=self._on_submit,
        ).pack(side="right")

        self.bind("<Return>", lambda _e: self._on_submit())
        self.lift()
        self.user_entry.focus_set()

    def _on_cancel(self) -> None:
        self.result = None
        self.destroy()

    def _on_submit(self) -> None:
        if not self.lock_mode and not self.ack_var.get():
            self.error_var.set("Please acknowledge the Authorized Educational & Lab Use Policy first.")
            return

        user = self.username_var.get().strip()
        pwd = self.password_var.get()
        try:
            if self.is_bootstrap:
                confirm = self.confirm_var.get()
                if pwd != confirm:
                    self.error_var.set("Passwords do not match.")
                    return
                self.result = self.storage.bootstrap_admin(user, pwd)
            else:
                self.result = self.storage.authenticate(user, pwd)
        except (ValueError, SecurityError) as exc:
            self.error_var.set(str(exc))
            self.password_var.set("")
            if self.is_bootstrap:
                self.confirm_var.set("")
            return

        self.password_var.set("")
        self.confirm_var.set("")
        self.destroy()


class BionicRemoteApp:
    """Main Tkinter desktop controller for BionicRemote."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_NAME} - Safe Kali LAN, SMB3 & RDP Manager")
        self.root.geometry("1180x760")
        self.root.minsize(980, 640)
        self.root.configure(background=PALETTE["bg"])
        _configure_theme(self.root)

        self.storage = VaultStorage()
        self.scanner = NetworkScanner()
        self.rdp_manager = RDPManager(self.storage)

        self.current_user: AppUser | None = None
        self._vmk: bytes = b""
        self._idle_after_id: str | None = None
        self._devices: dict[str, DiscoveredDevice] = {}
        self._profiles_by_id: dict[int, RDPProfile] = {}

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        if not self._authenticate(lock_mode=False):
            self._cleanup_and_exit()
            return

        self._build_ui()
        self._bind_idle_events()
        self._reset_idle_timer()
        self._refresh_all_views()

    # ------------------------------------------------------------------
    # Authentication & Idle Lock
    # ------------------------------------------------------------------
    def _authenticate(self, *, lock_mode: bool) -> bool:
        self.root.withdraw()
        dlg = AuthDialog(self.root, self.storage, lock_mode=lock_mode)
        self.root.wait_window(dlg)
        if dlg.result is None:
            return False
        self.current_user, self._vmk = dlg.result
        self.root.deiconify()
        return True

    def _bind_idle_events(self) -> None:
        for seq in ("<Key>", "<Motion>", "<Button>"):
            self.root.bind_all(seq, lambda _e: self._reset_idle_timer(), add="+")

    def _reset_idle_timer(self) -> None:
        if self._idle_after_id is not None:
            try:
                self.root.after_cancel(self._idle_after_id)
            except tk.TclError:
                pass
        if self.current_user is None:
            return
        try:
            mins = max(1, int(self.storage.get_setting("idle_lock_minutes", str(DEFAULT_IDLE_LOCK_MINUTES))))
        except ValueError:
            mins = DEFAULT_IDLE_LOCK_MINUTES
        self._idle_after_id = self.root.after(mins * 60 * 1000, self._lock_session)

    def _lock_session(self) -> None:
        if self.current_user is None:
            return
        actor_name = self.current_user.username
        self._vmk = b""
        self.storage.audit.log(actor=actor_name, action="SESSION_LOCK", outcome="LOCKED")
        if not self._authenticate(lock_mode=True):
            self._cleanup_and_exit()
            return
        self._update_session_header()
        self._refresh_all_views()
        self._reset_idle_timer()

    def _switch_user(self) -> None:
        if self.scanner.is_running():
            self.scanner.stop()
        if self.current_user:
            self.storage.audit.log(actor=self.current_user.username, action="AUTH_LOGOUT", outcome="OK")
        self._vmk = b""
        self.current_user = None
        if not self._authenticate(lock_mode=False):
            self._cleanup_and_exit()
            return
        self._update_session_header()
        self._refresh_all_views()
        self._reset_idle_timer()

    def _cleanup_and_exit(self) -> None:
        try:
            self.scanner.stop()
            self.rdp_manager.terminate_all()
            self._vmk = b""
            self.storage.close()
        finally:
            try:
                self.root.destroy()
            except tk.TclError:
                pass

    def _on_close(self) -> None:
        running = [s for s in self.rdp_manager.list_sessions() if s.status == "Running"]
        if running:
            if not messagebox.askyesno(
                "Active RDP Sessions",
                f"{len(running)} rdesktop session(s) are still running. Terminate them and exit?",
                parent=self.root,
            ):
                return
        self._cleanup_and_exit()

    # ------------------------------------------------------------------
    # UI Layout
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        header = ttk.Frame(self.root, style="Card.TFrame", padding=(14, 10))
        header.pack(fill="x", padx=10, pady=(10, 6))

        ttk.Label(
            header,
            text="BionicRemote  |  Authorized LAN Discovery, SMB3 & rdesktop Console",
            style="Header.TLabel",
        ).pack(side="left")

        self.session_label_var = tk.StringVar()
        ttk.Button(header, text="Switch User", command=self._switch_user).pack(side="right", padx=(6, 0))
        ttk.Button(header, text="Lock Session", command=self._lock_session).pack(side="right", padx=(6, 0))
        ttk.Label(header, textvariable=self.session_label_var, style="CardMuted.TLabel").pack(
            side="right", padx=(0, 14)
        )

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.tab_scan = ttk.Frame(self.notebook, padding=10)
        self.tab_users = ttk.Frame(self.notebook, padding=10)
        self.tab_samba = ttk.Frame(self.notebook, padding=10)
        self.tab_audit = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_scan, text="  LAN Discovery & rdesktop  ")
        self.notebook.add(self.tab_users, text="  Users, ACL & Vault  ")
        self.notebook.add(self.tab_samba, text="  BionicShare (SMB3)  ")
        self.notebook.add(self.tab_audit, text="  Security & Audit Log  ")

        self._build_scan_tab()
        self._build_users_tab()
        self._build_samba_tab()
        self._build_audit_tab()
        self._update_session_header()

    def _update_session_header(self) -> None:
        assert self.current_user is not None
        backend_name = self.storage.crypto.backend.backend_name
        self.session_label_var.set(
            f"Operator: {self.current_user.username} [{self.current_user.role.upper()}]  |  Vault: {backend_name}"
        )
        is_admin = self.current_user.role == "admin"
        state = "normal" if is_admin else "disabled"
        for btn in self._admin_only_widgets:
            btn.configure(state=state)
        self.operator_notice_var.set(
            ""
            if is_admin
            else "Standard Operator mode: you can only connect to devices explicitly granted in your ACL."
        )

    def _refresh_all_views(self) -> None:
        self._refresh_profiles()
        self._refresh_users_and_acl()
        self._refresh_samba_status()
        self._refresh_audit_log()
        self._refresh_device_table_access()

    # ------------------------------------------------------------------
    # Tab 1: LAN Discovery & rdesktop
    # ------------------------------------------------------------------
    def _build_scan_tab(self) -> None:
        ctrl = ttk.LabelFrame(self.tab_scan, text="Real-Time LAN Discovery (Private Subnets Only)", padding=10)
        ctrl.pack(fill="x", pady=(0, 8))

        self.networks = detect_local_networks()
        net_labels = [n.display_label() for n in self.networks]

        ttk.Label(ctrl, text="Interface:", style="Card.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.iface_var = tk.StringVar(value=net_labels[0] if net_labels else "")
        self.iface_combo = ttk.Combobox(ctrl, textvariable=self.iface_var, values=net_labels, width=34, state="readonly")
        self.iface_combo.grid(row=0, column=1, sticky="w", padx=(0, 12))
        self.iface_combo.bind("<<ComboboxSelected>>", self._on_iface_selected)

        ttk.Label(ctrl, text="Target CIDR:", style="Card.TLabel").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.cidr_var = tk.StringVar(value=self.networks[0].cidr if self.networks else "192.168.1.0/24")
        ttk.Entry(ctrl, textvariable=self.cidr_var, width=18).grid(row=0, column=3, sticky="w", padx=(0, 12))

        ttk.Label(ctrl, text="Engine:", style="Card.TLabel").grid(row=0, column=4, sticky="w", padx=(0, 6))
        self.engine_var = tk.StringVar(value="nmap")
        ttk.Combobox(
            ctrl, textvariable=self.engine_var, values=list(ALLOWED_SCAN_ENGINES), width=11, state="readonly"
        ).grid(row=0, column=5, sticky="w", padx=(0, 12))

        self.check_svc_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(ctrl, text="Check RDP(3389)/SMB(445)", variable=self.check_svc_var).grid(
            row=0, column=6, sticky="w", padx=(0, 12)
        )

        self.scan_btn = ttk.Button(ctrl, text="Start Scan", style="Accent.TButton", command=self._start_scan)
        self.scan_btn.grid(row=0, column=7, padx=(0, 6))
        self.stop_scan_btn = ttk.Button(ctrl, text="Stop", command=self._stop_scan, state="disabled")
        self.stop_scan_btn.grid(row=0, column=8)

        status_row = ttk.Frame(ctrl, style="Card.TFrame")
        status_row.grid(row=1, column=0, columnspan=9, sticky="ew", pady=(8, 0))
        self.scan_status_var = tk.StringVar(value="Ready. Select a local subnet and start discovery.")
        ttk.Label(status_row, textvariable=self.scan_status_var, style="CardMuted.TLabel").pack(side="left")
        self.scan_progress = ttk.Progressbar(status_row, mode="indeterminate", length=180)
        self.scan_progress.pack(side="right")

        # Discovered Devices Table
        table_frame = ttk.Frame(self.tab_scan)
        table_frame.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("ip", "hostname", "mac", "vendor", "latency", "services", "source", "acl")
        self.device_tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        headers = {
            "ip": ("IP Address", 125),
            "hostname": ("Hostname", 170),
            "mac": ("MAC Address", 140),
            "vendor": ("Vendor", 190),
            "latency": ("Latency", 85),
            "services": ("Open Services", 155),
            "source": ("Tool", 75),
            "acl": ("ACL Access", 95),
        }
        for col, (title, width) in headers.items():
            self.device_tree.heading(col, text=title)
            self.device_tree.column(col, width=width, anchor="w")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.device_tree.yview)
        self.device_tree.configure(yscrollcommand=vsb.set)
        self.device_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.device_tree.bind("<<TreeviewSelect>>", self._on_device_selected)

        # Bottom Split: rdesktop Launcher + Active Sessions
        bottom = ttk.Frame(self.tab_scan)
        bottom.pack(fill="x")

        rdp_box = ttk.LabelFrame(bottom, text="rdesktop Remote Session Launcher", padding=10)
        rdp_box.pack(side="left", fill="both", expand=True, padx=(0, 8))

        ttk.Label(rdp_box, text="Target IP/Host:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=3)
        self.rdp_host_var = tk.StringVar()
        ttk.Entry(rdp_box, textvariable=self.rdp_host_var, width=22).grid(row=0, column=1, sticky="w", padx=6)

        ttk.Label(rdp_box, text="Port:", style="Card.TLabel").grid(row=0, column=2, sticky="w", pady=3)
        self.rdp_port_var = tk.StringVar(value="3389")
        ttk.Entry(rdp_box, textvariable=self.rdp_port_var, width=7).grid(row=0, column=3, sticky="w", padx=6)

        ttk.Label(rdp_box, text="Vault Profile:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        self.rdp_profile_var = tk.StringVar(value="(Manual / Interactive)")
        self.rdp_profile_combo = ttk.Combobox(
            rdp_box, textvariable=self.rdp_profile_var, values=["(Manual / Interactive)"], width=28, state="readonly"
        )
        self.rdp_profile_combo.grid(row=1, column=1, columnspan=3, sticky="ew", padx=6)
        self.rdp_profile_combo.bind("<<ComboboxSelected>>", self._on_profile_picked)

        ttk.Label(rdp_box, text="RDP Username:", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=3)
        self.rdp_user_var = tk.StringVar()
        ttk.Entry(rdp_box, textvariable=self.rdp_user_var, width=22).grid(row=2, column=1, sticky="w", padx=6)

        ttk.Label(rdp_box, text="Resolution:", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=3)
        self.rdp_res_var = tk.StringVar(value="1280x800")
        ttk.Combobox(
            rdp_box,
            textvariable=self.rdp_res_var,
            values=["1024x768", "1280x800", "1366x768", "1600x900", "1920x1080"],
            width=11,
        ).grid(row=2, column=3, sticky="w", padx=6)

        ttk.Label(rdp_box, text="Session Pass:", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=3)
        self.rdp_pass_var = tk.StringVar()
        ttk.Entry(rdp_box, textvariable=self.rdp_pass_var, show="*", width=22).grid(row=3, column=1, sticky="w", padx=6)

        ttk.Label(rdp_box, text="Color Depth:", style="Card.TLabel").grid(row=3, column=2, sticky="w", pady=3)
        self.rdp_depth_var = tk.StringVar(value="24")
        ttk.Combobox(
            rdp_box, textvariable=self.rdp_depth_var, values=["16", "24", "32"], width=6, state="readonly"
        ).grid(row=3, column=3, sticky="w", padx=6)

        ttk.Label(
            rdp_box,
            text="Passwords pass via stdin (-p -) to prevent exposure in ps/proc; leave blank for interactive prompt.",
            style="CardMuted.TLabel",
        ).grid(row=4, column=0, columnspan=4, sticky="w", pady=(4, 6))

        btn_bar = ttk.Frame(rdp_box, style="Card.TFrame")
        btn_bar.grid(row=5, column=0, columnspan=4, sticky="ew")
        ttk.Button(btn_bar, text="Connect with rdesktop", style="Accent.TButton", command=self._connect_rdesktop).pack(
            side="left"
        )
        self.save_quick_profile_btn = ttk.Button(
            btn_bar, text="Save Encrypted Profile", command=self._save_quick_profile
        )
        self.save_quick_profile_btn.pack(side="left", padx=(8, 0))

        # Active Sessions Table
        sess_box = ttk.LabelFrame(bottom, text="Active & Recent rdesktop Sessions", padding=10)
        sess_box.pack(side="right", fill="both", expand=True)

        scols = ("id", "target", "user", "pid", "status")
        self.session_tree = ttk.Treeview(sess_box, columns=scols, show="headings", height=6, selectmode="browse")
        for col, title, w in (
            ("id", "ID", 70),
            ("target", "Target", 130),
            ("user", "RDP User", 105),
            ("pid", "PID", 60),
            ("status", "Status", 95),
        ):
            self.session_tree.heading(col, text=title)
            self.session_tree.column(col, width=w, anchor="w")
        self.session_tree.pack(fill="both", expand=True, pady=(0, 6))

        ttk.Button(sess_box, text="Terminate Selected Session", style="Danger.TButton", command=self._terminate_session).pack(
            anchor="e"
        )

    def _on_iface_selected(self, _event: object = None) -> None:
        idx = self.iface_combo.current()
        if 0 <= idx < len(self.networks):
            self.cidr_var.set(self.networks[idx].cidr)

    def _start_scan(self) -> None:
        cidr = self.cidr_var.get().strip()
        try:
            net = validate_private_cidr(cidr)
        except ValueError as exc:
            messagebox.showerror("Safety Policy Block", str(exc), parent=self.root)
            return

        iface = ""
        idx = self.iface_combo.current()
        if 0 <= idx < len(self.networks):
            iface = self.networks[idx].interface

        self._devices.clear()
        for iid in self.device_tree.get_children():
            self.device_tree.delete(iid)

        engine = self.engine_var.get()
        check_svc = self.check_svc_var.get()
        assert self.current_user is not None
        self.storage.audit.log(
            actor=self.current_user.username,
            action="LAN_SCAN_START",
            target=str(net),
            outcome="STARTED",
            details={"engine": engine, "check_services": check_svc},
        )

        self.scan_btn.configure(state="disabled")
        self.stop_scan_btn.configure(state="normal")
        self.scan_progress.start(12)
        self.scan_status_var.set(f"Scanning {net} with {engine}...")

        def on_dev(dev: DiscoveredDevice) -> None:
            self.root.after(0, lambda d=dev: self._upsert_device_row(d))

        def on_log(msg: str) -> None:
            self.root.after(0, lambda m=msg: self.scan_status_var.set(m))

        def on_done(ok: bool, msg: str) -> None:
            self.root.after(0, lambda: self._on_scan_finished(ok, msg, str(net), engine))

        try:
            self.scanner.start_scan(
                engine=engine,
                cidr=str(net),
                interface=iface,
                check_services=check_svc,
                on_device=on_dev,
                on_log=on_log,
                on_complete=on_done,
            )
        except Exception as exc:
            self._on_scan_finished(False, str(exc), str(net), engine)

    def _stop_scan(self) -> None:
        self.scanner.stop()
        self.scan_status_var.set("Stopping scan...")

    def _upsert_device_row(self, dev: DiscoveredDevice) -> None:
        if not self.root.winfo_exists():
            return
        self._devices[dev.ip] = dev
        acl_label = (
            "Allowed"
            if (self.current_user and self.storage.can_access_host(self.current_user, dev.ip))
            else "Restricted"
        )
        values = (
            dev.ip,
            dev.hostname or "-",
            dev.mac or "-",
            dev.vendor or "-",
            dev.latency or "-",
            dev.services or "-",
            dev.source,
            acl_label,
        )
        if self.device_tree.exists(dev.ip):
            self.device_tree.item(dev.ip, values=values)
        else:
            self.device_tree.insert("", "end", iid=dev.ip, values=values)
        self.scan_status_var.set(f"Discovered {len(self._devices)} host(s) in real time...")

    def _refresh_device_table_access(self) -> None:
        for ip_key, dev in self._devices.items():
            self._upsert_device_row(dev)

    def _on_scan_finished(self, ok: bool, msg: str, cidr: str, engine: str) -> None:
        if not self.root.winfo_exists():
            return
        self.scan_progress.stop()
        self.scan_btn.configure(state="normal")
        self.stop_scan_btn.configure(state="disabled")
        self.scan_status_var.set(msg)
        if self.current_user:
            self.storage.audit.log(
                actor=self.current_user.username,
                action="LAN_SCAN_DONE",
                target=cidr,
                outcome="OK" if ok else "ERROR",
                details={"engine": engine, "hosts": len(self._devices), "message": msg},
            )
            self._refresh_audit_log()
        if not ok and "cancelled" not in msg.lower():
            messagebox.showwarning("Scan Notice", msg, parent=self.root)

    def _on_device_selected(self, _event: object = None) -> None:
        sel = self.device_tree.selection()
        if not sel:
            return
        ip_str = sel[0]
        self.rdp_host_var.set(ip_str)
        # Auto-select matching vault profile if one exists
        for pid, prof in self._profiles_by_id.items():
            if prof.host == ip_str:
                self.rdp_profile_var.set(f"[{pid}] {prof.name} ({prof.host})")
                self._on_profile_picked()
                return
        self.rdp_profile_var.set("(Manual / Interactive)")

    def _on_profile_picked(self, _event: object = None) -> None:
        choice = self.rdp_profile_var.get()
        if choice.startswith("[") and "]" in choice:
            try:
                pid = int(choice[1 : choice.index("]")])
                prof = self._profiles_by_id.get(pid)
                if prof:
                    self.rdp_host_var.set(prof.host)
                    self.rdp_port_var.set(str(prof.port))
                    self.rdp_user_var.set(prof.rdp_username)
                    self.rdp_res_var.set(prof.resolution)
                    self.rdp_depth_var.set(str(prof.color_depth))
                    self.rdp_pass_var.set("")
            except ValueError:
                pass

    def _connect_rdesktop(self) -> None:
        assert self.current_user is not None
        choice = self.rdp_profile_var.get()
        host = self.rdp_host_var.get().strip()
        try:
            port = int(self.rdp_port_var.get().strip() or "3389")
            depth = int(self.rdp_depth_var.get().strip() or "24")
        except ValueError:
            messagebox.showerror("Invalid Input", "Port and Color Depth must be numeric.", parent=self.root)
            return

        rdp_user = self.rdp_user_var.get().strip()
        password = self.rdp_pass_var.get()
        domain = ""

        try:
            if choice.startswith("[") and "]" in choice:
                pid = int(choice[1 : choice.index("]")])
                prof, vault_secret = self.storage.get_profile_with_secret(self.current_user, self._vmk, pid)
                host = prof.host
                port = prof.port
                rdp_user = prof.rdp_username
                domain = prof.domain
                if not password:
                    password = vault_secret

            session = self.rdp_manager.connect(
                actor=self.current_user,
                host=host,
                port=port,
                rdp_username=rdp_user,
                password=password,
                domain=domain,
                resolution=self.rdp_res_var.get().strip() or "1280x800",
                color_depth=depth,
                on_update=lambda s, msg: self.root.after(0, lambda: self._on_rdp_update(s, msg)),
            )
            self.rdp_pass_var.set("")
            self._refresh_sessions_table()
            self._refresh_audit_log()
            self.scan_status_var.set(f"Launched rdesktop session {session.session_id} -> {session.host}:{session.port}")
        except (ValueError, FileNotFoundError, SecurityError) as exc:
            self.rdp_pass_var.set("")
            messagebox.showerror("rdesktop Connection Error", str(exc), parent=self.root)

    def _on_rdp_update(self, session: RDPSession, output_msg: str) -> None:
        if not self.root.winfo_exists():
            return
        self._refresh_sessions_table()
        self._refresh_audit_log()
        if session.exit_code not in (None, 0) and output_msg:
            self.scan_status_var.set(f"rdesktop {session.host} exited ({session.exit_code}): {output_msg[:120]}")

    def _refresh_sessions_table(self) -> None:
        for iid in self.session_tree.get_children():
            self.session_tree.delete(iid)
        for sess in reversed(self.rdp_manager.list_sessions()):
            self.session_tree.insert(
                "",
                "end",
                iid=sess.session_id,
                values=(sess.session_id, f"{sess.host}:{sess.port}", sess.rdp_username, sess.pid, sess.status),
            )

    def _terminate_session(self) -> None:
        assert self.current_user is not None
        sel = self.session_tree.selection()
        if not sel:
            return
        try:
            self.rdp_manager.terminate_session(sel[0], self.current_user)
            self._refresh_sessions_table()
            self._refresh_audit_log()
        except AuthorizationError as exc:
            messagebox.showerror("Access Denied", str(exc), parent=self.root)

    def _save_quick_profile(self) -> None:
        assert self.current_user is not None
        if self.current_user.role != "admin":
            messagebox.showerror("Admin Required", "Only administrators can save vault profiles.", parent=self.root)
            return
        host = self.rdp_host_var.get().strip()
        rdp_user = self.rdp_user_var.get().strip()
        if not host or not rdp_user:
            messagebox.showerror("Missing Fields", "Enter Target Host and RDP Username first.", parent=self.root)
            return
        name = simpledialog.askstring("Vault Profile Name", f"Profile name for {host}:", parent=self.root)
        if not name:
            return
        try:
            self.storage.save_rdp_profile(
                self.current_user,
                self._vmk,
                name=name,
                host=host,
                port=int(self.rdp_port_var.get().strip() or "3389"),
                rdp_username=rdp_user,
                rdp_password=self.rdp_pass_var.get(),
                resolution=self.rdp_res_var.get().strip() or "1280x800",
                color_depth=int(self.rdp_depth_var.get().strip() or "24"),
            )
            self.rdp_pass_var.set("")
            self._refresh_profiles()
            self._refresh_audit_log()
            messagebox.showinfo("Saved", f"Encrypted RDP profile '{name}' saved to vault.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Save Error", str(exc), parent=self.root)

    # ------------------------------------------------------------------
    # Tab 2: Users, ACL & Encrypted Vault
    # ------------------------------------------------------------------
    def _build_users_tab(self) -> None:
        self._admin_only_widgets: list[ttk.Widget] = [self.save_quick_profile_btn]

        self.operator_notice_var = tk.StringVar()
        ttk.Label(
            self.tab_users,
            textvariable=self.operator_notice_var,
            foreground=PALETTE["warning"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        top_split = ttk.Frame(self.tab_users)
        top_split.pack(fill="both", expand=True, pady=(0, 8))

        # Left: App Users
        users_box = ttk.LabelFrame(top_split, text="Application Users & RBAC", padding=10)
        users_box.pack(side="left", fill="both", expand=True, padx=(0, 8))

        ucols = ("username", "role", "active", "failed", "created")
        self.user_tree = ttk.Treeview(users_box, columns=ucols, show="headings", height=7, selectmode="browse")
        for col, title, w in (
            ("username", "Username", 120),
            ("role", "Role", 85),
            ("active", "Status", 75),
            ("failed", "Failed Logins", 90),
            ("created", "Created (UTC)", 150),
        ):
            self.user_tree.heading(col, text=title)
            self.user_tree.column(col, width=w, anchor="w")
        self.user_tree.pack(fill="both", expand=True, pady=(0, 8))

        ubtns = ttk.Frame(users_box, style="Card.TFrame")
        ubtns.pack(fill="x")
        b1 = ttk.Button(ubtns, text="Create User", style="Accent.TButton", command=self._dialog_create_user)
        b2 = ttk.Button(ubtns, text="Reset Password", command=self._dialog_reset_password)
        b3 = ttk.Button(ubtns, text="Toggle Role", command=self._toggle_user_role)
        b4 = ttk.Button(ubtns, text="Enable / Disable", command=self._toggle_user_active)
        b5 = ttk.Button(ubtns, text="Change My Password", command=self._dialog_change_own_password)
        for b in (b1, b2, b3, b4):
            b.pack(side="left", padx=(0, 6))
            self._admin_only_widgets.append(b)
        b5.pack(side="right")

        # Right: Device ACLs
        acl_box = ttk.LabelFrame(top_split, text="Operator Device Access Control (ACL)", padding=10)
        acl_box.pack(side="right", fill="both", expand=True)

        acols = ("username", "host", "granted_by", "created")
        self.acl_tree = ttk.Treeview(acl_box, columns=acols, show="headings", height=7, selectmode="browse")
        for col, title, w in (
            ("username", "Operator", 110),
            ("host", "Allowed Target IP", 130),
            ("granted_by", "Granted By", 100),
            ("created", "Created (UTC)", 140),
        ):
            self.acl_tree.heading(col, text=title)
            self.acl_tree.column(col, width=w, anchor="w")
        self.acl_tree.pack(fill="both", expand=True, pady=(0, 8))

        acl_ctrl = ttk.Frame(acl_box, style="Card.TFrame")
        acl_ctrl.pack(fill="x")
        ttk.Label(acl_ctrl, text="User:", style="Card.TLabel").pack(side="left")
        self.acl_user_var = tk.StringVar()
        ttk.Entry(acl_ctrl, textvariable=self.acl_user_var, width=14).pack(side="left", padx=(4, 8))
        ttk.Label(acl_ctrl, text="Target IP:", style="Card.TLabel").pack(side="left")
        self.acl_host_var = tk.StringVar()
        ttk.Entry(acl_ctrl, textvariable=self.acl_host_var, width=16).pack(side="left", padx=(4, 8))

        gbtn = ttk.Button(acl_ctrl, text="Grant", style="Accent.TButton", command=self._grant_acl)
        rbtn = ttk.Button(acl_ctrl, text="Revoke Selected", style="Danger.TButton", command=self._revoke_acl)
        gbtn.pack(side="left", padx=(0, 6))
        rbtn.pack(side="left")
        self._admin_only_widgets.extend([gbtn, rbtn])

        # Bottom: Encrypted RDP Profiles
        prof_box = ttk.LabelFrame(self.tab_users, text="Encrypted RDP Credential Vault (AES-256-GCM)", padding=10)
        prof_box.pack(fill="both", expand=True)

        pcols = ("id", "name", "host", "port", "rdp_user", "secret", "res", "updated")
        self.profile_tree = ttk.Treeview(prof_box, columns=pcols, show="headings", height=6, selectmode="browse")
        for col, title, w in (
            ("id", "ID", 45),
            ("name", "Profile Name", 150),
            ("host", "Target Host", 130),
            ("port", "Port", 60),
            ("rdp_user", "RDP Username", 130),
            ("secret", "Encrypted Secret", 125),
            ("res", "Display", 110),
            ("updated", "Updated (UTC)", 150),
        ):
            self.profile_tree.heading(col, text=title)
            self.profile_tree.column(col, width=w, anchor="w")
        self.profile_tree.pack(fill="both", expand=True, pady=(0, 8))

        pbtns = ttk.Frame(prof_box, style="Card.TFrame")
        pbtns.pack(fill="x")
        p_add = ttk.Button(pbtns, text="Add / Update Encrypted Profile", style="Accent.TButton", command=self._dialog_save_profile)
        p_del = ttk.Button(pbtns, text="Delete Selected Profile", style="Danger.TButton", command=self._delete_profile)
        p_add.pack(side="left", padx=(0, 8))
        p_del.pack(side="left")
        self._admin_only_widgets.extend([p_add, p_del])

    def _refresh_profiles(self) -> None:
        if not self.current_user:
            return
        profiles = self.storage.list_rdp_profiles(self.current_user)
        self._profiles_by_id = {p.id: p for p in profiles}

        for iid in self.profile_tree.get_children():
            self.profile_tree.delete(iid)
        combo_items = ["(Manual / Interactive)"]
        for p in profiles:
            self.profile_tree.insert(
                "",
                "end",
                iid=str(p.id),
                values=(
                    p.id,
                    p.name,
                    p.host,
                    p.port,
                    p.rdp_username,
                    "AES-256 Encrypted" if p.has_password else "Prompt at connect",
                    f"{p.resolution}@{p.color_depth}b",
                    p.updated_at,
                ),
            )
            combo_items.append(f"[{p.id}] {p.name} ({p.host})")
        self.rdp_profile_combo.configure(values=combo_items)

    def _refresh_users_and_acl(self) -> None:
        if not self.current_user:
            return
        for iid in self.user_tree.get_children():
            self.user_tree.delete(iid)
        if self.current_user.role == "admin":
            for u in self.storage.list_users(self.current_user):
                self.user_tree.insert(
                    "",
                    "end",
                    iid=u.username,
                    values=(
                        u.username,
                        u.role,
                        "Active" if u.is_active else "Disabled",
                        u.failed_attempts,
                        u.created_at,
                    ),
                )

        for iid in self.acl_tree.get_children():
            self.acl_tree.delete(iid)
        for rule in self.storage.list_acl_rules(self.current_user):
            self.acl_tree.insert(
                "",
                "end",
                iid=f"{rule.username}|{rule.host}",
                values=(rule.username, rule.host, rule.granted_by, rule.created_at),
            )

    def _dialog_create_user(self) -> None:
        assert self.current_user is not None
        dlg = tk.Toplevel(self.root)
        dlg.title("Create User")
        dlg.configure(background=PALETTE["surface"])
        dlg.transient(self.root)
        dlg.grab_set()

        u_var = tk.StringVar()
        p_var = tk.StringVar()
        r_var = tk.StringVar(value="operator")

        frm = ttk.Frame(dlg, padding=14, style="Card.TFrame")
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="Username:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(frm, textvariable=u_var, width=26).grid(row=0, column=1, pady=4, padx=6)
        ttk.Label(frm, text="Password (>=10 chars):", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(frm, textvariable=p_var, show="*", width=26).grid(row=1, column=1, pady=4, padx=6)
        ttk.Label(frm, text="Role:", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Combobox(frm, textvariable=r_var, values=list(ALLOWED_ROLES), state="readonly", width=23).grid(
            row=2, column=1, pady=4, padx=6
        )

        def _submit() -> None:
            try:
                assert self.current_user is not None
                self.storage.create_user(self.current_user, self._vmk, u_var.get(), p_var.get(), r_var.get())
                p_var.set("")
                dlg.destroy()
                self._refresh_users_and_acl()
                self._refresh_audit_log()
            except Exception as exc:
                messagebox.showerror("Create User Failed", str(exc), parent=dlg)

        ttk.Button(frm, text="Create", style="Accent.TButton", command=_submit).grid(
            row=3, column=1, sticky="e", pady=(10, 0), padx=6
        )

    def _dialog_reset_password(self) -> None:
        sel = self.user_tree.selection()
        if not sel:
            messagebox.showinfo("Select User", "Select a user row first.", parent=self.root)
            return
        self._prompt_password_reset(sel[0])

    def _dialog_change_own_password(self) -> None:
        assert self.current_user is not None
        self._prompt_password_reset(self.current_user.username)

    def _prompt_password_reset(self, target_username: str) -> None:
        assert self.current_user is not None
        pwd = simpledialog.askstring(
            "Reset Password",
            f"Enter new strong password for '{target_username}' (min 10 chars):",
            show="*",
            parent=self.root,
        )
        if not pwd:
            return
        try:
            self.storage.reset_user_password(self.current_user, self._vmk, target_username, pwd)
            self._refresh_audit_log()
            messagebox.showinfo("Updated", f"Password and wrapped vault key updated for '{target_username}'.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Error", str(exc), parent=self.root)

    def _toggle_user_role(self) -> None:
        assert self.current_user is not None
        sel = self.user_tree.selection()
        if not sel:
            return
        vals = self.user_tree.item(sel[0], "values")
        new_role = "admin" if vals[1] == "operator" else "operator"
        try:
            self.storage.set_user_role(self.current_user, sel[0], new_role)
            self._refresh_users_and_acl()
            self._refresh_audit_log()
        except Exception as exc:
            messagebox.showerror("Role Error", str(exc), parent=self.root)

    def _toggle_user_active(self) -> None:
        assert self.current_user is not None
        sel = self.user_tree.selection()
        if not sel:
            return
        vals = self.user_tree.item(sel[0], "values")
        new_active = vals[2] != "Active"
        try:
            self.storage.set_user_active(self.current_user, sel[0], new_active)
            self._refresh_users_and_acl()
            self._refresh_audit_log()
        except Exception as exc:
            messagebox.showerror("Status Error", str(exc), parent=self.root)

    def _grant_acl(self) -> None:
        assert self.current_user is not None
        try:
            self.storage.grant_device_access(
                self.current_user, self.acl_user_var.get().strip(), self.acl_host_var.get().strip()
            )
            self._refresh_users_and_acl()
            self._refresh_profiles()
            self._refresh_device_table_access()
            self._refresh_audit_log()
        except Exception as exc:
            messagebox.showerror("ACL Error", str(exc), parent=self.root)

    def _revoke_acl(self) -> None:
        assert self.current_user is not None
        sel = self.acl_tree.selection()
        if not sel:
            return
        uname, host = sel[0].split("|", 1)
        try:
            self.storage.revoke_device_access(self.current_user, uname, host)
            self._refresh_users_and_acl()
            self._refresh_profiles()
            self._refresh_device_table_access()
            self._refresh_audit_log()
        except Exception as exc:
            messagebox.showerror("ACL Error", str(exc), parent=self.root)

    def _dialog_save_profile(self) -> None:
        assert self.current_user is not None
        dlg = tk.Toplevel(self.root)
        dlg.title("Save Encrypted RDP Profile")
        dlg.configure(background=PALETTE["surface"])
        dlg.transient(self.root)
        dlg.grab_set()

        vars_map = {
            "name": tk.StringVar(),
            "host": tk.StringVar(value=self.rdp_host_var.get()),
            "port": tk.StringVar(value="3389"),
            "user": tk.StringVar(),
            "pass": tk.StringVar(),
            "domain": tk.StringVar(),
            "res": tk.StringVar(value="1280x800"),
            "depth": tk.StringVar(value="24"),
        }
        frm = ttk.Frame(dlg, padding=14, style="Card.TFrame")
        frm.pack(fill="both", expand=True)

        fields = [
            ("Profile Name:", "name", False),
            ("Private Target IP/Host:", "host", False),
            ("RDP Port:", "port", False),
            ("RDP Username:", "user", False),
            ("RDP Password (encrypted):", "pass", True),
            ("Domain (optional):", "domain", False),
            ("Resolution:", "res", False),
            ("Color Depth (16/24/32):", "depth", False),
        ]
        for idx, (lbl, key, is_secret) in enumerate(fields):
            ttk.Label(frm, text=lbl, style="Card.TLabel").grid(row=idx, column=0, sticky="w", pady=3)
            ttk.Entry(frm, textvariable=vars_map[key], show="*" if is_secret else "", width=28).grid(
                row=idx, column=1, pady=3, padx=6
            )

        def _save() -> None:
            try:
                assert self.current_user is not None
                self.storage.save_rdp_profile(
                    self.current_user,
                    self._vmk,
                    name=vars_map["name"].get(),
                    host=vars_map["host"].get(),
                    port=int(vars_map["port"].get() or "3389"),
                    rdp_username=vars_map["user"].get(),
                    rdp_password=vars_map["pass"].get(),
                    domain=vars_map["domain"].get(),
                    resolution=vars_map["res"].get() or "1280x800",
                    color_depth=int(vars_map["depth"].get() or "24"),
                )
                vars_map["pass"].set("")
                dlg.destroy()
                self._refresh_profiles()
                self._refresh_audit_log()
            except Exception as exc:
                messagebox.showerror("Save Profile Error", str(exc), parent=dlg)

        ttk.Button(frm, text="Encrypt & Save", style="Accent.TButton", command=_save).grid(
            row=len(fields), column=1, sticky="e", pady=(10, 0), padx=6
        )

    def _delete_profile(self) -> None:
        assert self.current_user is not None
        sel = self.profile_tree.selection()
        if not sel:
            return
        if not messagebox.askyesno("Confirm Delete", "Delete selected encrypted RDP profile?", parent=self.root):
            return
        try:
            self.storage.delete_rdp_profile(self.current_user, int(sel[0]))
            self._refresh_profiles()
            self._refresh_audit_log()
        except Exception as exc:
            messagebox.showerror("Delete Error", str(exc), parent=self.root)

    # ------------------------------------------------------------------
    # Tab 3: BionicShare (Samba)
    # ------------------------------------------------------------------
    def _build_samba_tab(self) -> None:
        status_box = ttk.LabelFrame(self.tab_samba, text="BionicShare Samba Status", padding=10)
        status_box.pack(fill="x", pady=(0, 8))

        self.samba_summary_var = tk.StringVar(value="Checking Samba status...")
        ttk.Label(status_box, textvariable=self.samba_summary_var, style="Card.TLabel", justify="left").pack(
            anchor="w", pady=(0, 6)
        )
        ttk.Button(status_box, text="Refresh Status", command=self._refresh_samba_status).pack(anchor="w")

        setup_box = ttk.LabelFrame(
            self.tab_samba, text="Hardened SMB3 Setup (remote_access.sh)", padding=10
        )
        setup_box.pack(fill="both", expand=True)

        form = ttk.Frame(setup_box, style="Card.TFrame")
        form.pack(fill="x")

        self.smb_dir_var = tk.StringVar(value=DEFAULT_SHARE_DIR)
        self.smb_user_var = tk.StringVar(value="bionicuser")
        self.smb_cidr_var = tk.StringVar(value=self.networks[0].cidr if self.networks else "192.168.1.0/24")
        self.smb_ro_var = tk.BooleanVar(value=False)
        self.smb_pass1_var = tk.StringVar()
        self.smb_pass2_var = tk.StringVar()

        ttk.Label(form, text="Share Directory:", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self.smb_dir_var, width=32).grid(row=0, column=1, sticky="w", padx=8)
        ttk.Label(form, text="Allowed LAN CIDR:", style="Card.TLabel").grid(row=0, column=2, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self.smb_cidr_var, width=20).grid(row=0, column=3, sticky="w", padx=8)

        ttk.Label(form, text="Samba User:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self.smb_user_var, width=32).grid(row=1, column=1, sticky="w", padx=8)
        ttk.Checkbutton(form, text="Read-Only Share", variable=self.smb_ro_var).grid(row=1, column=3, sticky="w", padx=8)

        ttk.Label(form, text="Samba Password (>=10):", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self.smb_pass1_var, show="*", width=32).grid(row=2, column=1, sticky="w", padx=8)
        ttk.Label(form, text="Confirm Password:", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=4)
        ttk.Entry(form, textvariable=self.smb_pass2_var, show="*", width=20).grid(row=2, column=3, sticky="w", padx=8)

        btn_row = ttk.Frame(setup_box, style="Card.TFrame")
        btn_row.pack(fill="x", pady=10)
        preview_btn = ttk.Button(btn_row, text="Preview (--dry-run)", command=self._samba_dry_run)
        apply_btn = ttk.Button(
            btn_row, text="Configure BionicShare (pkexec)", style="Accent.TButton", command=self._samba_apply
        )
        preview_btn.pack(side="left", padx=(0, 8))
        apply_btn.pack(side="left")
        self._admin_only_widgets.extend([preview_btn, apply_btn])

        self.samba_output = tk.Text(
            setup_box,
            height=13,
            bg="#0b1220",
            fg=PALETTE["fg"],
            insertbackground=PALETTE["fg"],
            relief="flat",
            font=("Consolas", 9),
        )
        self.samba_output.pack(fill="both", expand=True)

    def _refresh_samba_status(self) -> None:
        st = inspect_bionic_share(self.smb_dir_var.get().strip() or DEFAULT_SHARE_DIR)
        self.samba_summary_var.set(
            f"Script: {st.script_path} ({'found' if st.script_exists else 'missing'})  |  "
            f"smbd: {st.smbd_service_state}  |  "
            f"Share Folder Exists: {'yes' if st.share_dir_exists else 'no'}  |  "
            f"BionicShare Configured: {'yes' if st.bionicshare_configured else 'no'}  |  "
            f"SMB Encryption Enforced: {'YES' if st.smb_encryption_enforced else 'no'}"
        )
        self.samba_output.delete("1.0", "end")
        self.samba_output.insert("1.0", st.details)

    def _samba_dry_run(self) -> None:
        try:
            ok, out = run_remote_access_dry_run(
                share_dir=self.smb_dir_var.get().strip(),
                samba_user=self.smb_user_var.get().strip(),
                allow_cidr=self.smb_cidr_var.get().strip(),
                read_only=self.smb_ro_var.get(),
            )
            self.samba_output.delete("1.0", "end")
            self.samba_output.insert("1.0", out)
            if not ok:
                messagebox.showwarning("Dry-Run Output", "Check the preview log for details.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Validation Error", str(exc), parent=self.root)

    def _samba_apply(self) -> None:
        assert self.current_user is not None
        if self.current_user.role != "admin":
            return
        p1, p2 = self.smb_pass1_var.get(), self.smb_pass2_var.get()
        if p1 != p2:
            messagebox.showerror("Mismatch", "Samba passwords do not match.", parent=self.root)
            return
        if len(p1) < 10:
            messagebox.showerror("Weak Password", "Samba password must be at least 10 characters.", parent=self.root)
            return

        self.samba_output.delete("1.0", "end")
        self.samba_output.insert("1.0", "Running remote_access.sh with elevated privileges...\n")

        def _worker() -> None:
            try:
                ok, out = run_remote_access_elevated(
                    share_dir=self.smb_dir_var.get().strip(),
                    samba_user=self.smb_user_var.get().strip(),
                    samba_password=p1,
                    allow_cidr=self.smb_cidr_var.get().strip(),
                    read_only=self.smb_ro_var.get(),
                )
            except Exception as exc:
                ok, out = False, str(exc)

            def _done() -> None:
                self.smb_pass1_var.set("")
                self.smb_pass2_var.set("")
                if not self.root.winfo_exists():
                    return
                self.samba_output.delete("1.0", "end")
                self.samba_output.insert("1.0", out)
                assert self.current_user is not None
                self.storage.audit.log(
                    actor=self.current_user.username,
                    action="SAMBA_BIONICSHARE_SETUP",
                    target=self.smb_dir_var.get().strip(),
                    outcome="OK" if ok else "ERROR",
                )
                self._refresh_samba_status()
                self._refresh_audit_log()

            self.root.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Tab 4: Security & Audit Log
    # ------------------------------------------------------------------
    def _build_audit_tab(self) -> None:
        posture = ttk.LabelFrame(self.tab_audit, text="Active Safety & Security Controls", padding=10)
        posture.pack(fill="x", pady=(0, 8))
        posture_text = (
            "1. Authentication: Memory-hard scrypt password hashes, 5-attempt brute-force lockout, idle auto-lock.\n"
            "2. Encryption: AES-256-GCM envelope vault for stored RDP credentials; Samba enforces SMB3 + smb encrypt=required.\n"
            "3. Secret Isolation: rdesktop receives secrets over stdin (-p -); remote_access.sh uses --password-stdin.\n"
            "4. Access Control: RBAC (admin vs operator) + per-target IP ACLs (default-deny for operators).\n"
            "5. Network Guardrails: Discovery & RDP targets restricted strictly to private RFC1918/local subnets (<=4096 hosts)."
        )
        ttk.Label(posture, text=posture_text, style="Card.TLabel", justify="left").pack(anchor="w")

        toolbar = ttk.Frame(self.tab_audit)
        toolbar.pack(fill="x", pady=(0, 6))
        ttk.Label(toolbar, text="Filter Action:").pack(side="left", padx=(0, 6))
        self.audit_filter_var = tk.StringVar()
        ttk.Entry(toolbar, textvariable=self.audit_filter_var, width=22).pack(side="left", padx=(0, 8))
        ttk.Button(toolbar, text="Refresh Log", command=self._refresh_audit_log).pack(side="left")

        acols = ("timestamp", "actor", "action", "target", "outcome", "details")
        self.audit_tree = ttk.Treeview(self.tab_audit, columns=acols, show="headings", selectmode="browse")
        for col, title, w in (
            ("timestamp", "Timestamp (UTC)", 160),
            ("actor", "Actor", 105),
            ("action", "Action", 170),
            ("target", "Target", 160),
            ("outcome", "Outcome", 100),
            ("details", "Details", 340),
        ):
            self.audit_tree.heading(col, text=title)
            self.audit_tree.column(col, width=w, anchor="w")
        self.audit_tree.pack(fill="both", expand=True)

    def _refresh_audit_log(self) -> None:
        for iid in self.audit_tree.get_children():
            self.audit_tree.delete(iid)
        events = self.storage.audit.read_recent(limit=200, action_filter=self.audit_filter_var.get().strip())
        for idx, ev in enumerate(events):
            self.audit_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    ev.timestamp,
                    ev.actor,
                    ev.action,
                    ev.target,
                    ev.outcome,
                    json.dumps(ev.details) if ev.details else "",
                ),
            )


def launch_gui() -> int:
    root = tk.Tk()
    try:
        BionicRemoteApp(root)
    except CryptoDependencyError as exc:
        root.withdraw()
        messagebox.showerror("Missing Security Dependency", str(exc))
        root.destroy()
        return 1
    try:
        if root.winfo_exists():
            root.mainloop()
    except tk.TclError:
        pass
    return 0
