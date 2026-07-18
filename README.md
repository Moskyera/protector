# Protector

**Quantum-resistant encrypted secret vault** for Windows & Linux.

Local, zero-knowledge, no accounts, no backdoors. Without your master password **or** threshold Shamir shares, the `.protector` file is cryptographically useless — even to you.

## Features

| Feature | Description |
|--------|-------------|
| Passwords | Site logins with generator |
| Secure notes | Free-form encrypted notes |
| API keys | Service tokens |
| TOTP seeds | Live 6-digit codes (RFC 6238) |
| Recovery codes | Multi-line backup codes |
| Seed phrases | BIP39 12–24 words (validated) |
| Shamir recovery | K-of-N DEK shares (optional) |
| Portable file | `*.protector` export/import across OS installs |
| Clipboard | Auto-clear after copy (GUI) |
| Auto-lock | Inactivity lock in GUI |

## Security model

- **AES-256-GCM** — bulk encryption (post-quantum appropriate key size)
- **Argon2id** — memory-hard KDF for master password
- **DEK/KEK hierarchy** — random 256-bit data key wrapped by password-derived key
- **Shamir Secret Sharing (GF(256))** — optional recovery without vendor backdoor
- **No RSA/ECC** in the vault confidentiality path
- **Unix vault perms** — files written as mode `0600` on Linux/macOS

If you forget the master password and do not have enough Shamir shares, **recovery is impossible by design**.

## Project layout

```
protector/
├── protector-core/          # crypto, vault, shamir, bip39, totp, paths
├── protector-cli/           # protector CLI
├── protector-gui/           # native desktop app (egui)
├── installer/               # Windows NSIS/MSI
├── installer/linux/         # Linux tarball, .deb, install scripts
└── .github/workflows/ci.yml # CI Linux + Windows
```

## Build

Requirements: [Rust](https://rustup.rs/) 1.75+

### Windows

```powershell
cd protector
cargo build --release
# target\release\protector.exe  target\release\protector-gui.exe
```

### Linux

```bash
# Ubuntu/Debian GUI deps
sudo apt install build-essential pkg-config \
  libxkbcommon-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  libgtk-3-dev

cd protector
cargo build --release
# target/release/protector  target/release/protector-gui

# Package tarball + .deb
bash installer/linux/build.sh
```

```bash
cargo test --workspace
```

### Default vault locations

| OS | Path |
|----|------|
| **Linux** | `~/.local/share/protector/vault.protector` (XDG) |
| **Windows** | `%USERPROFILE%\Protector\vault.protector` |
| **macOS** | `~/Library/Application Support/Protector/vault.protector` |

Vault files are **portable across OSes** — copy the `.protector` file and use the same master password.

## Windows installer

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build.ps1
powershell -ExecutionPolicy Bypass -File .\installer\build.ps1 -Msi
```

Outputs in `installer\dist\`:

| File | Description |
|------|-------------|
| `Protector-Setup-0.1.0.exe` | NSIS installer |
| `Protector-Portable-0.1.0.zip` | Portable ZIP |
| `Protector-0.1.0.msi` | MSI (with WiX) |

## Linux install

```bash
# From release tarball (installer/linux/dist/)
tar xzf protector-0.1.0-linux-x86_64.tar.gz -C /tmp/protector
cd /tmp/protector   # contents: bin/, share/, install.sh
./install.sh --user           # ~/.local/bin + desktop entry
# or
sudo ./install.sh --system    # /usr/local

# From .deb
sudo dpkg -i protector_0.1.0_amd64.deb

# Uninstall (vault files are kept)
./uninstall.sh --user
```

Artifacts: `installer/linux/dist/*.tar.gz` and `*.deb`.

Uninstall **never** deletes `*.protector` vault files.

## CLI quick start

```bash
# create vault (uses platform default path if -p omitted)
protector create -n "My Vault"
protector create -p ~/.local/share/protector/vault.protector -n "My Vault"

# passwords, seeds, totp
protector add-password -p vault.protector -t GitHub -u alice --generate
protector add-seed -p vault.protector -t "Main wallet" --generate --words 24
protector totp --secret JBSWY3DPEHPK3PXP
protector totp -p vault.protector --entry "GitHub 2FA" --watch

# export / shamir
protector export -p vault.protector -d ~/backup/vault.protector
protector shamir-setup -p vault.protector -k 3 -n 5
```

## GUI

```bash
cargo run -p protector-gui --release
# or after install: protector-gui
```

1. Create or Open a vault  
2. Add passwords, seeds, TOTP, etc.  
3. Open a TOTP entry for a **live 6-digit code**  
4. **Copy** secrets — clipboard **auto-clears** (default 45s; clears on Lock)  
5. **Export…** before uninstalling  
6. Optional **Shamir** recovery shares  

## Uninstall / reinstall workflow

1. Export or copy `vault.protector` to external storage  
2. Uninstall the app  
3. Install Protector on the new machine (Windows or Linux)  
4. Open the `.protector` file with your master password  

## Vault file

- Extension: `.protector`
- Format: JSON envelope + Base64 AEAD blobs
- Cipher: AES-256-GCM
- KDF: Argon2id (default 64 MiB memory, t=3, p=4)

## License

MIT
