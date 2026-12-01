# Smartcard Login Enrollment (`smartcard_login_enrollment`)

A native **Rust + GTK4** desktop application for enrolling and managing hardware smart card certificates for **Linux PAM PKCS#11 user authentication** (`pam_pkcs11`)—enabling smart card login, screensaver unlock, `sudo`, and Polkit authentication on Debian, Ubuntu, and Linux Mint.

---

## Features

- **Automatic PKCS#11 & PC/SC Hardware Discovery**:
  - Scans hardware tokens via `p11-kit-proxy.so` (auto-discovered across multi-arch system library paths) and monitors physical PC/SC reader presence (`pcsc`).
  - Filters out virtual software/trust tokens (`p11-kit-trust`, `System Trust`, Intel `SGX`, GNOME Keyring / Secret Service) and deduplicates cards exposed by multiple PKCS#11 modules.
  - Parses X.509 certificates (`x509-parser`), prioritizing client authentication certificates (e.g., CNS `CNS0`) over qualified signature certificates, and surfaces token PIN status warnings (*PIN locked*, *final try remaining*, *low attempts*).
- **Pinless Enrollment via Polkit (`pkexec`)**:
  - Reads only public X.509 certificates during enrollment—no smart card PIN needs to be entered in the GUI.
  - Invokes a headless privileged helper (`--privileged-enroll` / `--privileged-remove`) via `pkexec` to safely update root-owned PAM configuration files.
- **Automatic `pam_pkcs11` Configuration Sync**:
  - Probes registered modules in `/etc/pkcs11/modules` and `/usr/share/p11-kit/modules` to resolve the exact PKCS#11 `.so` driver that cleanly exposes the selected certificate without failing `C_GetTokenInfo` across slots.
  - Updates `/etc/pam_pkcs11/pam_pkcs11.conf` with the resolved `module`, enforces `cert_policy = signature;` (unless explicitly configured otherwise), and sets `algorithm = "sha256";` under `mapper digest`.
  - Manages `/etc/pam_pkcs11/digest_mapping` (`<SHA256_COLON_FINGERPRINT> -> <username>`) and stores certificate PEM + JSON metadata under `/etc/pam_pkcs11/certificates/` with strict private permissions (`root:<user_gid>`, `0640` files / `0750` directory).
- **Live PAM Stack Status Detection**:
  - Inspects `/etc/pam.d/common-auth` and `/etc/pam.d/common-auth-priority` for active `pam_pkcs11.so` entries and summarizes authentication coverage (System Login, Screensaver, Sudo, Polkit).
- **Optional Intel SGX Integrity Binding (`sgx-fscrypt`)**:
  - If an `sgx-fscrypt` daemon socket is present (`/run/sgx-fscrypt/daemon.sock` or `SGX_FSCRYPT_SOCKET`), computes and updates an RFC 2104 HMAC-SHA256 binding tag (`SGX-SMARTCARD-BINDING-V1`) over the user's enrolled digests in `/etc/pam_pkcs11/sgx_smartcard_hmac`.
- **Internationalization (`po/` Catalogs)**:
  - Native English UI with built-in Italian translation (`po/it.po` embedded at compile time and customizable via `/usr/share/smartcard_login_enrollment/po/<lang>.po`).

---

## Requirements

### Build Dependencies (Debian / Ubuntu / Linux Mint)
- **Rust toolchain** (Edition **2024**)
- System headers & libraries:
  - `libgtk-4-dev`
  - `libpcsclite-dev`
  - `pkg-config`, `build-essential`

### Runtime Dependencies
- `libgtk-4-1`
- `pcscd`, `libpcsclite1`
- `p11-kit`, `p11-kit-modules`, `libp11-kit0`
- `libpam-pkcs11`
- `pkexec` (Polkit)
- A PKCS#11 hardware module supporting your smart card (e.g., `ate-pkcs11` for Modello ATe / CNS or `opensc-pkcs11` for standard PKCS#15 tokens)

---

## Building, Packaging & Testing

### Run from Source
```bash
git clone https://github.com/corradoproietti/smartcard_login_enrollment.git
cd smartcard_login_enrollment
cargo run --release
```

### Build Debian Package (`.deb`)
The packaging script compiles with `--remap-path-prefix` (stripping local host paths) and `strip --strip-unneeded`:
```bash
./scripts/build-deb.sh
sudo dpkg -i smartcard-login-enrollment_0.1.0_amd64.deb
```

Package contents installed by the `.deb`:
- `/usr/bin/smartcard_login_enrollment`
- `/usr/share/applications/smartcard-login-enrollment.desktop`
- `/usr/share/icons/hicolor/scalable/apps/smartcard-login-enrollment.svg`
- `/usr/share/smartcard_login_enrollment/po/{it.po,smartcard_login_enrollment.pot}`

### Run Tests
```bash
cargo test
```
Runs 8 unit/integration tests covering gettext `.po` catalog parsing, `pam_pkcs11.conf` parsing and synchronization, SHA-1/SHA-256 digest normalization, `p11-kit` module discovery, SGX HMAC determinism, and non-destructive slot scanning.

---

## Configuration (CLI Flags & Environment Variables)

The GUI application handles configuration flags and environment variables cleanly (forwarding empty args to GTK4):

| CLI Flag | Environment Variable | Default / Purpose |
| :--- | :--- | :--- |
| `--user <USER>` | `SMARTCARD_USER` | Target Linux username (defaults to effective UID user) |
| `--config <PATH>` | `SMARTCARD_ENROLL_CONF` | Path to `pam_pkcs11.conf` (default: `/etc/pam_pkcs11/pam_pkcs11.conf`) |
| `--mapfile <PATH>` | `SMARTCARD_MAPFILE` | Override `digest_mapping` path |
| `--certs-dir <PATH>` | `SMARTCARD_CERTS_DIR` | Override enrolled certificates metadata directory |
| `--pkcs11-module <PATH>` | `SMARTCARD_P11KIT_PROXY` | Override path to `p11-kit-proxy.so` |
| `--sgx-socket <PATH>` | `SGX_FSCRYPT_SOCKET` | Optional `sgx-fscrypt` daemon UNIX socket (default: `/run/sgx-fscrypt/daemon.sock`) |
| `--pam-common-auth <PATH>` | `SMARTCARD_PAM_COMMON_AUTH` | Override `/etc/pam.d/common-auth` path |
| `--pam-common-auth-priority <PATH>` | `SMARTCARD_PAM_COMMON_AUTH_PRIORITY` | Override `/etc/pam.d/common-auth-priority` path |
| — | `SMARTCARD_DIGEST_ALGO` | Digest algorithm for `mapper digest` (default: `sha256`) |
| — | `SMARTCARD_CERT_POLICY` | Verification policy in `pam_pkcs11.conf` (default: `signature`) |
| — | `SMARTCARD_LANG` | Force UI language (`en`, `it`; falls back to `LC_ALL`/`LC_MESSAGES`/`LANG`) |
| — | `SMARTCARD_APP_ID` | Override GTK Application ID (default: `org.linuxmint.smartcard_login_enrollment`) |

### Headless Privileged Helper Modes (invoked internally via `pkexec`)
- `smartcard_login_enrollment --privileged-enroll --user <USER> --digest <SHA256> ...`
- `smartcard_login_enrollment --privileged-remove --user <USER> --digest <SHA256> ...`

---

## Project Structure

```text
smartcard_login_enrollment/
├── Cargo.toml
├── Cargo.lock
├── LICENSE
├── README.md
├── assets/
│   ├── smartcard-login-enrollment.desktop
│   └── icons/hicolor/scalable/apps/smartcard-login-enrollment.svg
├── po/
│   ├── it.po                               # Italian translation catalog
│   └── smartcard_login_enrollment.pot      # Translation template
├── scripts/
│   └── build-deb.sh                        # Reproducible release build + .deb packager
└── src/
    ├── main.rs                             # Entrypoint, privileged CLI dispatch, unit tests
    ├── config.rs                           # `pam_pkcs11.conf`, PAM status & p11-kit discovery
    ├── pkcs11_backend.rs                   # `cryptoki` + `pcsc` token scan & module resolver
    ├── cert.rs                             # X.509 parsing, SHA-256 fingerprints, SGX HMAC
    ├── storage.rs                          # Polkit `pkexec` enroll/remove & conf sync
    ├── i18n.rs                             # `.po` parser & runtime localization (`tr!`/`trf!`)
    └── ui.rs                               # GTK4 user interface & real-time reader refresh
```

---

## License

Licensed under the [MIT License](LICENSE).
