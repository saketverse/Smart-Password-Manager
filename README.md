# 🔒 Smart Password Manager

A secure, GUI-based password manager built with Python, tkinter, and the
`cryptography` library. Built as a portfolio project to demonstrate
security-conscious development practices.

## Features

- **Master password login** — a single master password unlocks the vault.
  The master password itself is **never stored**; it's used to derive an
  encryption key via PBKDF2 (390,000 iterations, SHA-256).
- **AES encryption (Fernet)** — all saved credentials are encrypted at rest
  in `vault.dat`. Without the correct master password, the file is useless.
- **Strong password generator** — customizable length, with options for
  uppercase letters, digits, and symbols. Uses Python's `secrets` module
  (cryptographically secure randomness, not `random`).
- **Search** — instantly filter saved credentials by site or username.
- **Add / view / delete** credentials through a simple GUI.
- **Show/Hide & Copy** — passwords are masked by default; reveal or copy
  to clipboard on demand.

## How the security works

1. On first run, you create a master password. A random 16-byte salt is
   generated and saved to `vault.salt`.
2. Your master password + salt are run through PBKDF2-HMAC-SHA256
   (390,000 iterations) to derive a 256-bit encryption key.
3. That key is used with `Fernet` (AES-128 in CBC mode + HMAC for
   authentication) to encrypt/decrypt `vault.dat`, which holds your
   credentials as encrypted JSON.
4. If you enter the wrong master password, decryption fails and you're
   denied access — there's no way to "reset" or bypass it without the
   correct password, which is the point.

**Note:** This is an educational/portfolio project. For real-world
password management, use a vetted, audited tool. Highlights worth
mentioning in an interview: PBKDF2 key derivation, authenticated
encryption (Fernet), `secrets` module for randomness, and separating the
salt from the encrypted vault.

## Setup

```bash
pip install cryptography
python password_manager.py
```

Requires Python 3.8+.

## Files created at runtime

- `vault.dat` — your encrypted credentials (safe to back up, useless
  without your master password)
- `vault.salt` — the salt used in key derivation (needed to log in again,
  keep alongside `vault.dat`)

## Possible extensions (great for a resume bullet point)

- Auto-lock after inactivity
- Password strength meter on the Add Credential screen
- Export/import (encrypted) vault backups
- Clipboard auto-clear after N seconds
- Two-factor unlock (TOTP)
