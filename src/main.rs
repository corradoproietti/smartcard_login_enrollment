mod cert;
mod config;
mod i18n;
mod pkcs11_backend;
mod storage;
mod ui;

use gtk4::Application;
use gtk4::prelude::*;

fn main() {
    i18n::init();

    // If launched via `pkexec <exe> --privileged-enroll / --privileged-remove`, run headless CLI mode
    if let Some(exit_code) = storage::maybe_run_privileged_cli() {
        std::process::exit(exit_code);
    }

    let app_id = std::env::var("SMARTCARD_APP_ID")
        .unwrap_or_else(|_| "org.linuxmint.smartcard_login_enrollment".to_string());

    let app = Application::builder().application_id(&app_id).build();

    app.connect_activate(|app| {
        ui::build_ui(app);
    });

    // Pass empty args to GTK so application-specific CLI flags (--config, --user, etc.) are handled by config::PamPkcs11Config
    app.run_with_args::<&str>(&[]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_i18n_catalog_and_formatting() {
        let it_map = i18n::parse_po(include_str!("../po/it.po"));
        assert_eq!(
            it_map.get("Smartcard Authentication").map(String::as_str),
            Some("Autenticazione Smartcard")
        );
        assert_eq!(
            it_map.get("Enroll").map(String::as_str),
            Some("Registra")
        );
    }

    #[test]
    fn test_parse_system_pam_pkcs11_conf() {
        let cfg = config::PamPkcs11Config::load();
        assert!(cfg.module_path.to_string_lossy().contains("p11-kit-proxy.so"));
        assert!(!cfg.digest_mapfile.as_os_str().is_empty());
    }

    #[test]
    fn test_sha_normalization() {
        let norm_sha1 = cert::normalize_sha1_colon("0102030405060708090a0b0c0d0e0f1011121314");
        assert_eq!(
            norm_sha1.as_deref(),
            Some("01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14")
        );
        let sample_sha256_raw = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let norm_sha256 = cert::normalize_sha1_colon(sample_sha256_raw).unwrap();
        assert_eq!(norm_sha256.len(), 95);
        assert_eq!(
            cert::normalize_sha1_clean(&norm_sha256),
            sample_sha256_raw.to_ascii_uppercase()
        );
    }

    #[test]
    fn test_live_scan() {
        let cfg = config::PamPkcs11Config::load();
        let res = pkcs11_backend::scan_smartcards(&cfg.module_path);
        assert!(res.module_loaded || res.module_error.is_some());
    }

    #[test]
    fn test_discover_p11kit_hardware_modules_and_resolve() {
        let mods = config::discover_p11kit_hardware_modules();
        assert!(!mods.is_empty());
        let cfg = config::PamPkcs11Config::load();
        let scan = pkcs11_backend::scan_smartcards(&cfg.module_path);
        if let Some(first_card) = scan.cards.first()
            && let Some(first_cert) = first_card.certificates.first()
            && let Some(resolved) =
                pkcs11_backend::resolve_pkcs11_module_for_cert(&first_cert.parsed.sha1_colon)
        {
            assert!(resolved.exists());
        }
    }

    #[test]
    fn test_sync_pam_pkcs11_conf_enforces_signature_and_module() {
        let tmp_dir = std::env::temp_dir();
        let tmp_conf = tmp_dir.join("test_pam_pkcs11_sync.conf");
        let tmp_mapfile = tmp_dir.join("test_digest_mapping");
        let dummy_mod = config::discover_p11kit_hardware_modules()
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("/tmp/dummy_pkcs11.so"));

        let sample = "pam_pkcs11 {\n  pkcs11_module active_mod {\n    module = /old/module.so;\n    cert_policy = no_signature;\n  }\n  mapper digest {\n    module = internal;\n  }\n}\n";
        std::fs::write(&tmp_conf, sample).unwrap();

        let mut cfg = config::PamPkcs11Config::load_from_path(&tmp_conf);
        cfg.digest_mapfile = tmp_mapfile;

        storage::sync_pam_pkcs11_conf(&cfg, Some(&dummy_mod)).unwrap();

        let updated = std::fs::read_to_string(&tmp_conf).unwrap();
        let _ = std::fs::remove_file(&tmp_conf);

        let expected_mod_line = format!("module = {};", dummy_mod.display());
        assert!(updated.contains(&expected_mod_line));
        assert!(updated.contains("cert_policy = signature;"));
        assert!(updated.contains("algorithm = \"sha256\";"));
        assert!(!updated.contains("no_signature"));
        assert!(updated.contains("module = internal;"));
    }

    #[test]
    fn test_sgx_smartcard_mac_determinism() {
        let key = [0x42u8; 64];
        let user_a = config::current_username();
        let user_b = format!("{user_a}_alt");
        let digests = vec![
            cert::normalize_sha1_colon(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .unwrap(),
        ];
        let mac1 = cert::compute_sgx_smartcard_mac(&key, &user_a, &digests);
        let mac2 = cert::compute_sgx_smartcard_mac(&key, &user_a, &digests);
        let mac_other = cert::compute_sgx_smartcard_mac(&key, &user_b, &digests);
        assert_eq!(mac1.len(), 64);
        assert_eq!(mac1, mac2);
        assert_ne!(mac1, mac_other);
    }

    #[test]
    fn test_load_enrolled_cards_for_current_user() {
        let cfg = config::PamPkcs11Config::load();
        let username = config::current_username();
        if cfg.digest_mapfile.exists() {
            let cards = storage::load_enrolled_cards_for_user(&cfg, &username);
            for card in &cards {
                assert_eq!(card.username, username);
                assert!(!card.sha1_colon.is_empty());
            }
        }
    }
}
