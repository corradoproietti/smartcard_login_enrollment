#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

PKG_NAME="smartcard-login-enrollment"
PKG_VERSION="0.1.0"
ARCH="amd64"
DEB_NAME="${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
BUILD_ROOT="${PROJECT_DIR}/target/deb-staging/${PKG_NAME}_${PKG_VERSION}_${ARCH}"

echo "📦 [1/3] Compilazione release di smartcard_login_enrollment..."
REMAP_FLAGS="--remap-path-prefix=${PROJECT_DIR}=/build/${PKG_NAME} --remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-${HOME}/.rustup}=/rustup --remap-path-prefix=${HOME}=/home/builder"
RUSTFLAGS="${RUSTFLAGS:-} ${REMAP_FLAGS}" cargo build --release

echo "📂 [2/3] Preparazione struttura pacchetto Debian (${DEB_NAME})..."
rm -rf "${BUILD_ROOT}"
mkdir -p "${BUILD_ROOT}/DEBIAN"
mkdir -p "${BUILD_ROOT}/usr/bin"
mkdir -p "${BUILD_ROOT}/usr/share/applications"
mkdir -p "${BUILD_ROOT}/usr/share/icons/hicolor/scalable/apps"
mkdir -p "${BUILD_ROOT}/usr/share/smartcard_login_enrollment/po"

# Eseguibile principale
install -m 0755 "${PROJECT_DIR}/target/release/smartcard_login_enrollment" "${BUILD_ROOT}/usr/bin/smartcard_login_enrollment"
strip --strip-unneeded "${BUILD_ROOT}/usr/bin/smartcard_login_enrollment" 2>/dev/null || true

# Icona SVG
install -m 0644 "${PROJECT_DIR}/assets/icons/hicolor/scalable/apps/smartcard-login-enrollment.svg" \
    "${BUILD_ROOT}/usr/share/icons/hicolor/scalable/apps/smartcard-login-enrollment.svg"

# Cataloghi traduzioni (.po / .pot)
install -m 0644 "${PROJECT_DIR}/po/it.po" "${BUILD_ROOT}/usr/share/smartcard_login_enrollment/po/it.po"
install -m 0644 "${PROJECT_DIR}/po/smartcard_login_enrollment.pot" "${BUILD_ROOT}/usr/share/smartcard_login_enrollment/po/smartcard_login_enrollment.pot"

# File .desktop di sistema
sed 's|^Exec=.*|Exec=/usr/bin/smartcard_login_enrollment|' \
    "${PROJECT_DIR}/assets/smartcard-login-enrollment.desktop" > "${BUILD_ROOT}/usr/share/applications/smartcard-login-enrollment.desktop"
chmod 0644 "${BUILD_ROOT}/usr/share/applications/smartcard-login-enrollment.desktop"

# Calcolo Installed-Size in KB
INSTALLED_SIZE="$(du -sk "${BUILD_ROOT}" | cut -f1)"

# DEBIAN/control — richiede il driver ate-pkcs11 e l'intera suite PKCS#11 / PAM PKCS#11
cat << EOF > "${BUILD_ROOT}/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: ate-pkcs11 (>= 0.1.0), pcscd, libpcsclite1, p11-kit, p11-kit-modules, libp11-kit0, opensc, opensc-pkcs11, libpam-pkcs11, pkexec | policykit-1, libgtk-4-1, libc6 (>= 2.34)
Maintainer: Smart Card Suite Maintainers <root@localhost>
Description: Gestore di associazione Smart Card all'utente per autenticazione PAM PKCS#11
 Applicazione grafica GTK4 per associare e gestire i certificati delle Smart Card
 (Modello ATe e CNS) all'account utente di sistema tramite il sottosistema PAM
 PKCS#11 (/etc/pam_pkcs11/digest_mapping) e il framework PKCS#11 p11-kit.
EOF
chmod 0644 "${BUILD_ROOT}/DEBIAN/control"

# DEBIAN/postinst
cat << 'EOF' > "${BUILD_ROOT}/DEBIAN/postinst"
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    mkdir -p /etc/pam_pkcs11/certificates || true
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/postinst"

# DEBIAN/postrm
cat << 'EOF' > "${BUILD_ROOT}/DEBIAN/postrm"
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/postrm"

echo "🔨 [3/3] Generazione pacchetto ${DEB_NAME}..."
dpkg-deb --build --root-owner-group "${BUILD_ROOT}" "${PROJECT_DIR}/${DEB_NAME}"
echo "✅ Pacchetto creato: ${PROJECT_DIR}/${DEB_NAME}"
