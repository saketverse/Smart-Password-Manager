"""
Smart Password Manager
A secure, GUI-based password manager built with Python and tkinter.

Features:
- Master password protection (PBKDF2-derived key, never stored)
- AES encryption (Fernet) for all saved credentials
- Strong password generator
- Search saved credentials
- Add / view / delete entries

Run:
    python password_manager.py

First run creates 'vault.dat' (encrypted credential store) and
'vault.salt' (random salt used for key derivation) in the same folder.
"""

import os
import json
import base64
import secrets
import string
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_FILE = "vault.dat"
SALT_FILE = "vault.salt"
PBKDF2_ITERATIONS = 390_000


# --------------------------------------------------------------------------
# Crypto helpers
# --------------------------------------------------------------------------

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from the master password + salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def load_or_create_salt() -> bytes:
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    salt = secrets.token_bytes(16)
    with open(SALT_FILE, "wb") as f:
        f.write(salt)
    return salt


def vault_exists() -> bool:
    return os.path.exists(VAULT_FILE)


def load_vault(fernet: Fernet) -> list:
    """Return list of credential dicts. Raises InvalidToken on wrong password."""
    if not vault_exists():
        return []
    with open(VAULT_FILE, "rb") as f:
        encrypted = f.read()
    if not encrypted:
        return []
    decrypted = fernet.decrypt(encrypted)
    return json.loads(decrypted.decode("utf-8"))


def save_vault(fernet: Fernet, entries: list) -> None:
    data = json.dumps(entries).encode("utf-8")
    encrypted = fernet.encrypt(data)
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted)


# --------------------------------------------------------------------------
# Password generator
# --------------------------------------------------------------------------

def generate_password(length=16, use_upper=True, use_digits=True, use_symbols=True) -> str:
    pool = string.ascii_lowercase
    if use_upper:
        pool += string.ascii_uppercase
    if use_digits:
        pool += string.digits
    if use_symbols:
        pool += "!@#$%^&*()-_=+[]{}"

    if not pool:
        pool = string.ascii_letters

    # Guarantee at least one char from each selected category
    password_chars = [secrets.choice(string.ascii_lowercase)]
    if use_upper:
        password_chars.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        password_chars.append(secrets.choice(string.digits))
    if use_symbols:
        password_chars.append(secrets.choice("!@#$%^&*()-_=+[]{}"))

    remaining = length - len(password_chars)
    password_chars += [secrets.choice(pool) for _ in range(max(remaining, 0))]
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])


# --------------------------------------------------------------------------
# Login / Master password window
# --------------------------------------------------------------------------

class LoginWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Smart Password Manager - Login")
        self.geometry("380x230")
        self.resizable(False, False)
        self.fernet = None

        is_new = not vault_exists()
        prompt = "Create a master password" if is_new else "Enter your master password"

        tk.Label(self, text="🔒 Smart Password Manager", font=("Segoe UI", 14, "bold")).pack(pady=(20, 5))
        tk.Label(self, text=prompt, font=("Segoe UI", 10)).pack(pady=(0, 10))

        self.pw_var = tk.StringVar()
        entry = tk.Entry(self, textvariable=self.pw_var, show="*", width=30, font=("Segoe UI", 11))
        entry.pack(pady=5)
        entry.focus()
        entry.bind("<Return>", lambda e: self.attempt_login())

        if is_new:
            self.confirm_var = tk.StringVar()
            confirm_entry = tk.Entry(self, textvariable=self.confirm_var, show="*", width=30, font=("Segoe UI", 11))
            confirm_entry.pack(pady=5)
            confirm_entry.insert(0, "")
            confirm_entry.bind("<Return>", lambda e: self.attempt_login())
            tk.Label(self, text="Confirm master password", font=("Segoe UI", 8), fg="gray").pack()
        else:
            self.confirm_var = None

        tk.Button(self, text="Unlock" if not is_new else "Create Vault",
                  command=self.attempt_login, bg="#2563eb", fg="white",
                  font=("Segoe UI", 10, "bold"), width=15).pack(pady=15)

        self.is_new = is_new
        self.unlocked_fernet = None
        self.protocol("WM_DELETE_WINDOW", self.destroy)

    def attempt_login(self):
        password = self.pw_var.get()
        if not password:
            messagebox.showerror("Error", "Master password cannot be empty.")
            return

        if self.is_new:
            if password != self.confirm_var.get():
                messagebox.showerror("Error", "Passwords do not match.")
                return
            if len(password) < 8:
                messagebox.showwarning("Weak Password", "Use at least 8 characters for your master password.")
                return

        salt = load_or_create_salt()
        key = derive_key(password, salt)
        fernet = Fernet(key)

        if not self.is_new:
            try:
                load_vault(fernet)  # test decryption
            except (InvalidToken, Exception):
                messagebox.showerror("Error", "Incorrect master password.")
                return
        else:
            save_vault(fernet, [])  # initialize empty vault

        self.unlocked_fernet = fernet
        self.destroy()


# --------------------------------------------------------------------------
# Main App Window
# --------------------------------------------------------------------------

class PasswordManagerApp(tk.Tk):
    def __init__(self, fernet: Fernet):
        super().__init__()
        self.fernet = fernet
        self.entries = load_vault(fernet)

        self.title("Smart Password Manager")
        self.geometry("760x480")
        self.minsize(680, 420)

        self._build_ui()
        self._refresh_table()

    # ---------------- UI BUILD ----------------
    def _build_ui(self):
        top_frame = tk.Frame(self, pady=10, padx=10)
        top_frame.pack(fill="x")

        tk.Label(top_frame, text="🔍 Search:", font=("Segoe UI", 10)).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self._refresh_table())
        tk.Entry(top_frame, textvariable=self.search_var, width=30).pack(side="left", padx=5)

        tk.Button(top_frame, text="➕ Add Credential", command=self.open_add_dialog,
                  bg="#16a34a", fg="white").pack(side="right", padx=5)
        tk.Button(top_frame, text="🔑 Generate Password", command=self.open_generator_dialog,
                  bg="#9333ea", fg="white").pack(side="right", padx=5)

        # Table
        columns = ("site", "username", "password")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("site", text="Site / App")
        self.tree.heading("username", text="Username")
        self.tree.heading("password", text="Password")
        self.tree.column("site", width=220)
        self.tree.column("username", width=220)
        self.tree.column("password", width=220)
        self.tree.pack(fill="both", expand=True, padx=10, pady=5)

        bottom_frame = tk.Frame(self, pady=8, padx=10)
        bottom_frame.pack(fill="x")
        tk.Button(bottom_frame, text="👁 Show/Hide Password", command=self.toggle_password_visibility).pack(side="left")
        tk.Button(bottom_frame, text="📋 Copy Password", command=self.copy_password).pack(side="left", padx=5)
        tk.Button(bottom_frame, text="🗑 Delete Selected", command=self.delete_selected, bg="#dc2626", fg="white").pack(side="right")

        self.passwords_hidden = True

    # ---------------- TABLE LOGIC ----------------
    def _refresh_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

        query = self.search_var.get().lower().strip()
        for idx, entry in enumerate(self.entries):
            if query and query not in entry["site"].lower() and query not in entry["username"].lower():
                continue
            display_pw = "•" * 10 if self.passwords_hidden else entry["password"]
            self.tree.insert("", "end", iid=str(idx), values=(entry["site"], entry["username"], display_pw))

    def toggle_password_visibility(self):
        self.passwords_hidden = not self.passwords_hidden
        self._refresh_table()

    def copy_password(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("No selection", "Select a credential first.")
            return
        idx = int(selected[0])
        password = self.entries[idx]["password"]
        self.clipboard_clear()
        self.clipboard_append(password)
        messagebox.showinfo("Copied", "Password copied to clipboard.")

    def delete_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("No selection", "Select a credential to delete.")
            return
        idx = int(selected[0])
        site = self.entries[idx]["site"]
        if messagebox.askyesno("Confirm Delete", f"Delete credential for '{site}'?"):
            del self.entries[idx]
            save_vault(self.fernet, self.entries)
            self._refresh_table()

    # ---------------- ADD CREDENTIAL ----------------
    def open_add_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Add Credential")
        dialog.geometry("340x260")
        dialog.resizable(False, False)
        dialog.grab_set()

        tk.Label(dialog, text="Site / App name:").pack(anchor="w", padx=15, pady=(15, 0))
        site_var = tk.StringVar()
        tk.Entry(dialog, textvariable=site_var, width=35).pack(padx=15)

        tk.Label(dialog, text="Username / Email:").pack(anchor="w", padx=15, pady=(10, 0))
        user_var = tk.StringVar()
        tk.Entry(dialog, textvariable=user_var, width=35).pack(padx=15)

        tk.Label(dialog, text="Password:").pack(anchor="w", padx=15, pady=(10, 0))
        pw_var = tk.StringVar()
        pw_entry = tk.Entry(dialog, textvariable=pw_var, width=27)
        pw_entry.pack(side="left", padx=(15, 5), pady=(0, 5))

        def fill_generated():
            pw_var.set(generate_password())

        tk.Button(dialog, text="Generate", command=fill_generated).pack(side="left")

        def save_entry():
            site = site_var.get().strip()
            user = user_var.get().strip()
            pw = pw_var.get()
            if not site or not user or not pw:
                messagebox.showerror("Error", "All fields are required.", parent=dialog)
                return
            self.entries.append({"site": site, "username": user, "password": pw})
            save_vault(self.fernet, self.entries)
            self._refresh_table()
            dialog.destroy()

        tk.Frame(dialog, height=10).pack()
        tk.Button(dialog, text="Save Credential", command=save_entry,
                  bg="#2563eb", fg="white").pack(pady=15)

    # ---------------- GENERATOR DIALOG ----------------
    def open_generator_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Password Generator")
        dialog.geometry("340x260")
        dialog.resizable(False, False)
        dialog.grab_set()

        tk.Label(dialog, text="Length:").pack(anchor="w", padx=15, pady=(15, 0))
        length_var = tk.IntVar(value=16)
        tk.Spinbox(dialog, from_=8, to=64, textvariable=length_var, width=10).pack(anchor="w", padx=15)

        upper_var = tk.BooleanVar(value=True)
        digit_var = tk.BooleanVar(value=True)
        symbol_var = tk.BooleanVar(value=True)
        tk.Checkbutton(dialog, text="Include uppercase letters", variable=upper_var).pack(anchor="w", padx=15, pady=(10, 0))
        tk.Checkbutton(dialog, text="Include numbers", variable=digit_var).pack(anchor="w", padx=15)
        tk.Checkbutton(dialog, text="Include symbols", variable=symbol_var).pack(anchor="w", padx=15)

        result_var = tk.StringVar()
        result_entry = tk.Entry(dialog, textvariable=result_var, width=30, font=("Consolas", 11), justify="center")
        result_entry.pack(pady=15)

        def do_generate():
            pw = generate_password(length_var.get(), upper_var.get(), digit_var.get(), symbol_var.get())
            result_var.set(pw)

        def do_copy():
            if result_var.get():
                self.clipboard_clear()
                self.clipboard_append(result_var.get())
                messagebox.showinfo("Copied", "Password copied to clipboard.", parent=dialog)

        btn_frame = tk.Frame(dialog)
        btn_frame.pack()
        tk.Button(btn_frame, text="Generate", command=do_generate, bg="#9333ea", fg="white").pack(side="left", padx=5)
        tk.Button(btn_frame, text="Copy", command=do_copy).pack(side="left", padx=5)

        do_generate()


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main():
    login = LoginWindow()
    login.mainloop()

    if login.unlocked_fernet is None:
        return  # user closed login window

    app = PasswordManagerApp(login.unlocked_fernet)
    app.mainloop()


if __name__ == "__main__":
    main()
