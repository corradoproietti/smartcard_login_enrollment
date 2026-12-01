use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::cert::{
    ParsedCert, compute_sgx_smartcard_mac, normalize_sha1_clean, normalize_sha1_colon,
};
use crate::config::PamPkcs11Config;
use crate::i18n::tr;
use crate::trf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CardMetadataJson {
    pub custom_label: String,
    pub token_label: String,
    pub enrolled_at: String,
    pub enrolled_by: String,
}

#[derive(Debug, Clone)]
pub struct EnrolledCardEntry {
    pub sha1_colon: String,
    pub username: String,
    pub custom_label: Option<String>,
    pub token_label: Option<String>,
    pub enrolled_at: Option<String>,
    pub cert: Option<ParsedCert>,
}

impl EnrolledCardEntry {
    pub fn display_title(&self) -> String {
        if let Some(lbl) = &self.custom_label {
            if !lbl.trim().is_empty() {
                return lbl.clone();
            }
        }
        if let Some(cert) = &self.cert {
            return format!("{} ({})", cert.subject_cn, cert.purpose_label);
        }
        if let Some(tl) = &self.token_label {
            if !tl.trim().is_empty() {
                return tl.clone();
            }
        }
        let short_fp = if self.sha1_colon.len() >= 17 {
            format!(
                "{}…{}",
                &self.sha1_colon[..11],
                &self.sha1_colon[self.sha1_colon.len() - 8..]
            )
        } else {
            self.sha1_colon.clone()
        };
        trf!("Enrolled Smartcard ({0})", short_fp)
    }
}

pub fn load_enrolled_cards_for_user(
    cfg: &PamPkcs11Config,
    username: &str,
) -> Vec<EnrolledCardEntry> {
    let certs_by_sha1 = load_cached_certificates(&cfg.certificates_dir);
    let meta_by_sha1 = load_cached_metadata(&cfg.certificates_dir);

    let Ok(content) = fs::read_to_string(&cfg.digest_mapfile) else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once("->") else {
            continue;
        };
        let mapped_user = right.trim();
        if mapped_user != username {
            continue;
        }
        let Some(sha1_colon) = normalize_sha1_colon(left.trim()) else {
            continue;
        };
        let sha1_clean = normalize_sha1_clean(&sha1_colon);
        let cert = certs_by_sha1.get(&sha1_clean).cloned();
        let meta = meta_by_sha1.get(&sha1_clean);

        entries.push(EnrolledCardEntry {
            sha1_colon,
            username: mapped_user.to_string(),
            custom_label: meta
                .map(|m| m.custom_label.clone())
                .filter(|s| !s.is_empty()),
            token_label: meta
                .map(|m| m.token_label.clone())
                .filter(|s| !s.is_empty()),
            enrolled_at: meta
                .map(|m| m.enrolled_at.clone())
                .filter(|s| !s.is_empty()),
            cert,
        });
    }

    entries
}

fn load_cached_certificates(certs_dir: &Path) -> HashMap<String, ParsedCert> {
    let mut map = HashMap::new();
    let Ok(read_dir) = fs::read_dir(certs_dir) else {
        return map;
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if ext != "crt" && ext != "pem" && ext != "cer" && ext != "der" {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(parsed) = ParsedCert::from_pem_or_der(&bytes) {
                map.insert(parsed.legacy_sha1_clean_hex(), parsed.clone());
                map.insert(parsed.sha1_clean_hex(), parsed);
            }
        }
    }

    map
}

fn load_cached_metadata(certs_dir: &Path) -> HashMap<String, CardMetadataJson> {
    let mut map = HashMap::new();
    let Ok(read_dir) = fs::read_dir(certs_dir) else {
        return map;
    };

    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let clean = normalize_sha1_clean(stem);
        if clean.len() == 64 || clean.len() == 40 {
            if let Ok(content) = fs::read_to_string(&path) {
                if let Ok(meta) = serde_json::from_str::<CardMetadataJson>(&content) {
                    map.insert(clean, meta);
                }
            }
        }
    }

    map
}

fn run_pkexec(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| trf!("Failed to determine executable path: {0}", e))?;

    let output = Command::new("pkexec")
        .arg(&exe)
        .args(args)
        .output()
        .map_err(|e| trf!("Failed to launch pkexec: {0}", e))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.code() == Some(126) || output.status.code() == Some(127) {
            Err(tr("Authorization cancelled by user."))
        } else if stderr.is_empty() {
            Err(trf!(
                "Privileged operation failed (exit code: {0})",
                output.status.code().unwrap_or(-1)
            ))
        } else {
            Err(stderr)
        }
    }
}

/// Calls `pkexec <current_exe> --privileged-enroll ...`
pub fn invoke_pkexec_enroll(
    cfg: &PamPkcs11Config,
    username: &str,
    sha1_colon: &str,
    custom_label: &str,
    token_label: &str,
    cert_pem: Option<&str>,
) -> Result<(), String> {
    let label_b64 = BASE64.encode(custom_label.as_bytes());
    let token_b64 = BASE64.encode(token_label.as_bytes());
    let cert_b64 = cert_pem.map(|p| BASE64.encode(p.as_bytes())).unwrap_or_default();
    let module_b64 = crate::pkcs11_backend::resolve_pkcs11_module_for_cert(sha1_colon)
        .map(|p| BASE64.encode(p.to_string_lossy().as_bytes()))
        .unwrap_or_default();
    let conf_str = cfg.conf_path.to_string_lossy();
    let mapfile_str = cfg.digest_mapfile.to_string_lossy();
    let certs_str = cfg.certificates_dir.to_string_lossy();
    let sgx_sock_str = cfg.sgx_daemon_socket.to_string_lossy();

    run_pkexec(&[
        "--privileged-enroll",
        "--config",
        &conf_str,
        "--mapfile",
        &mapfile_str,
        "--certs-dir",
        &certs_str,
        "--sgx-socket",
        &sgx_sock_str,
        "--user",
        username,
        "--digest",
        sha1_colon,
        "--label-b64",
        &label_b64,
        "--token-b64",
        &token_b64,
        "--cert-b64",
        &cert_b64,
        "--module-b64",
        &module_b64,
    ])
}

/// Calls `pkexec <current_exe> --privileged-remove ...`
pub fn invoke_pkexec_remove(
    cfg: &PamPkcs11Config,
    username: &str,
    sha1_colon: &str,
) -> Result<(), String> {
    let conf_str = cfg.conf_path.to_string_lossy();
    let mapfile_str = cfg.digest_mapfile.to_string_lossy();
    let certs_str = cfg.certificates_dir.to_string_lossy();
    let sgx_sock_str = cfg.sgx_daemon_socket.to_string_lossy();

    run_pkexec(&[
        "--privileged-remove",
        "--config",
        &conf_str,
        "--mapfile",
        &mapfile_str,
        "--certs-dir",
        &certs_str,
        "--sgx-socket",
        &sgx_sock_str,
        "--user",
        username,
        "--digest",
        sha1_colon,
    ])
}

/// Executes privileged operations when launched as root via `pkexec`
pub fn maybe_run_privileged_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return None;
    }

    match args[1].as_str() {
        "--privileged-enroll" => match run_privileged_enroll(&args[2..]) {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("{e}");
                Some(1)
            }
        },
        "--privileged-remove" => match run_privileged_remove(&args[2..]) {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("{e}");
                Some(1)
            }
        },
        _ => None,
    }
}

fn get_arg_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn validate_username(user: &str) -> Result<(), String> {
    if user.is_empty()
        || user.len() > 64
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(tr("Invalid username."));
    }
    Ok(())
}

fn build_privileged_config(args: &[String]) -> PamPkcs11Config {
    let mut cfg = if let Some(conf) = get_arg_val(args, "--config") {
        PamPkcs11Config::load_from_path(Path::new(conf))
    } else {
        PamPkcs11Config::load()
    };
    if let Some(mf) = get_arg_val(args, "--mapfile") {
        cfg.digest_mapfile = PathBuf::from(mf);
    }
    if let Some(cd) = get_arg_val(args, "--certs-dir") {
        cfg.certificates_dir = PathBuf::from(cd);
    }
    if let Some(sock) = get_arg_val(args, "--sgx-socket") {
        cfg.sgx_daemon_socket = PathBuf::from(sock);
    }
    cfg
}

fn run_privileged_enroll(args: &[String]) -> Result<(), String> {
    let user = get_arg_val(args, "--user").ok_or_else(|| tr("Missing --user parameter"))?;
    validate_username(user)?;

    let raw_digest =
        get_arg_val(args, "--digest").ok_or_else(|| tr("Missing --digest parameter"))?;
    let sha1_colon =
        normalize_sha1_colon(raw_digest).ok_or_else(|| tr("Invalid SHA-1 digest format"))?;
    let sha1_clean = normalize_sha1_clean(&sha1_colon);

    let label_b64 = get_arg_val(args, "--label-b64").unwrap_or("");
    let token_b64 = get_arg_val(args, "--token-b64").unwrap_or("");
    let cert_b64 = get_arg_val(args, "--cert-b64").unwrap_or("");
    let module_b64 = get_arg_val(args, "--module-b64").unwrap_or("");

    let custom_label = BASE64
        .decode(label_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let token_label = BASE64
        .decode(token_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let cert_pem = BASE64
        .decode(cert_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let detected_module = BASE64
        .decode(module_b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.exists())
        .or_else(|| crate::pkcs11_backend::resolve_pkcs11_module_for_cert(&sha1_colon));

    let cfg = build_privileged_config(args);

    // 0. Align pam_pkcs11.conf with the detected p11-kit module, cert_policy, and digest algorithm
    sync_pam_pkcs11_conf(&cfg, detected_module.as_deref())?;

    // 1. Update digest_mapping
    let existing = fs::read_to_string(&cfg.digest_mapfile).unwrap_or_default();
    let mut lines: Vec<String> = Vec::new();
    let mut already_present = false;

    for line in existing.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some((left, right)) = trimmed.split_once("->") {
            if let Some(norm) = normalize_sha1_colon(left.trim()) {
                if norm == sha1_colon && right.trim() == user {
                    already_present = true;
                }
            }
        }
        lines.push(line.to_string());
    }

    if !already_present {
        lines.push(format!("{sha1_colon} -> {user}"));
    }

    let mut new_content = lines.join("\n");
    if !new_content.ends_with('\n') {
        new_content.push('\n');
    }

    if let Some(parent) = cfg.digest_mapfile.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&cfg.digest_mapfile, &new_content)
        .map_err(|e| trf!("Failed to write {0}: {1}", cfg.digest_mapfile.display(), e))?;
    set_private_user_group_perms(&cfg.digest_mapfile, user, 0o640);

    // 2. Save certificate & metadata in certificates_dir with 0640 root:<user_gid> privacy
    let _ = fs::create_dir_all(&cfg.certificates_dir);
    set_private_user_group_perms(&cfg.certificates_dir, user, 0o750);
    if !cert_pem.trim().is_empty() {
        let cert_path = cfg.certificates_dir.join(format!("{sha1_clean}.crt"));
        fs::write(&cert_path, cert_pem.as_bytes())
            .map_err(|e| trf!("Failed to save certificate {0}: {1}", cert_path.display(), e))?;
        set_private_user_group_perms(&cert_path, user, 0o640);
    }

    let meta = CardMetadataJson {
        custom_label: custom_label.trim().to_string(),
        token_label: token_label.trim().to_string(),
        enrolled_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        enrolled_by: user.to_string(),
    };
    if let Ok(json_str) = serde_json::to_string_pretty(&meta) {
        let meta_path = cfg.certificates_dir.join(format!("{sha1_clean}.json"));
        let _ = fs::write(&meta_path, json_str.as_bytes());
        set_private_user_group_perms(&meta_path, user, 0o640);
    }

    // 3. Bind the updated digest_mapping to the Intel SGX hardware vault
    update_sgx_smartcard_binding(user, &cfg.digest_mapfile, &cfg.sgx_daemon_socket);

    Ok(())
}

fn run_privileged_remove(args: &[String]) -> Result<(), String> {
    let user = get_arg_val(args, "--user").ok_or_else(|| tr("Missing --user parameter"))?;
    validate_username(user)?;

    let raw_digest =
        get_arg_val(args, "--digest").ok_or_else(|| tr("Missing --digest parameter"))?;
    let sha1_colon =
        normalize_sha1_colon(raw_digest).ok_or_else(|| tr("Invalid SHA-1 digest format"))?;
    let sha1_clean = normalize_sha1_clean(&sha1_colon);

    let cfg = build_privileged_config(args);

    let existing = fs::read_to_string(&cfg.digest_mapfile).unwrap_or_default();
    let mut kept_lines: Vec<String> = Vec::new();
    let mut still_used_by_others = false;

    for line in existing.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some((left, right)) = trimmed.split_once("->") {
            if let Some(norm) = normalize_sha1_colon(left.trim()) {
                if norm == sha1_colon {
                    if right.trim() == user {
                        continue;
                    } else {
                        still_used_by_others = true;
                    }
                }
            }
        }
        if !line.trim().is_empty() {
            kept_lines.push(line.to_string());
        }
    }

    let mut new_content = kept_lines.join("\n");
    if !new_content.is_empty() && !new_content.ends_with('\n') {
        new_content.push('\n');
    }

    fs::write(&cfg.digest_mapfile, &new_content)
        .map_err(|e| trf!("Failed to update {0}: {1}", cfg.digest_mapfile.display(), e))?;
    set_private_user_group_perms(&cfg.digest_mapfile, user, 0o640);

    if !still_used_by_others {
        let cert_path = cfg.certificates_dir.join(format!("{sha1_clean}.crt"));
        let meta_path = cfg.certificates_dir.join(format!("{sha1_clean}.json"));
        let _ = fs::remove_file(cert_path);
        let _ = fs::remove_file(meta_path);
    }

    update_sgx_smartcard_binding(user, &cfg.digest_mapfile, &cfg.sgx_daemon_socket);

    Ok(())
}

/// Sets file/directory ownership to `root:<user_primary_gid>` and restricts mode (e.g. `0640` / `0750`)
/// so that personal certificate data and digest mappings are never world-readable (`o=---`).
fn set_private_user_group_perms(path: &Path, username: &str, mode: u32) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let Ok(c_user) = std::ffi::CString::new(username) else {
        return;
    };
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if !pwd.is_null() {
            let gid = (*pwd).pw_gid;
            let _ = libc::chown(c_path.as_ptr(), 0, gid);
        }
    }
}

/// Requests the 64-byte hardware-sealed master key from `sgx-fscryptd` over `sgx_socket`
/// (`OP_PKCS11_MASTER_KEY = 4`) and writes an RFC 2104 HMAC-SHA256 integrity tag for `user`'s
/// enrolled smartcard digests to `<digest_mapfile>.sgx`.
pub fn update_sgx_smartcard_binding(user: &str, digest_mapfile: &Path, sgx_socket: &Path) {
    let Some(mut master_key) = fetch_sgx_master_key_for_user(user, sgx_socket) else {
        return;
    };

    let mut user_digests = Vec::new();
    if let Ok(content) = fs::read_to_string(digest_mapfile) {
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if let Some((left, right)) = trimmed.split_once("->")
                && right.trim() == user
                && let Some(norm) = normalize_sha1_colon(left.trim())
            {
                user_digests.push(norm);
            }
        }
    }

    let mac = compute_sgx_smartcard_mac(&master_key, user, &user_digests);
    master_key.fill(0);

    let sgx_hmac_path = digest_mapfile.with_extension("sgx");
    let existing = fs::read_to_string(&sgx_hmac_path).unwrap_or_default();
    let mut lines = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((u, _)) = trimmed.split_once(':')
            && u.trim() == user
        {
            continue;
        }
        lines.push(trimmed.to_string());
    }
    if !user_digests.is_empty() {
        lines.push(format!("{user}:{mac}"));
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    if fs::write(&sgx_hmac_path, out).is_ok() {
        set_private_user_group_perms(&sgx_hmac_path, user, 0o640);
    }
}

fn fetch_sgx_master_key_for_user(username: &str, sgx_socket: &Path) -> Option<[u8; 64]> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(sgx_socket).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let name_bytes = username.as_bytes();
    let name_len = (name_bytes.len() as u16).to_le_bytes();
    let mut req = Vec::with_capacity(3 + name_bytes.len());
    req.push(4u8); // OP_PKCS11_MASTER_KEY
    req.extend_from_slice(&name_len);
    req.extend_from_slice(name_bytes);
    stream.write_all(&req).ok()?;

    let mut header = [0u8; 5];
    stream.read_exact(&mut header).ok()?;
    let status = header[0];
    let len = u32::from_le_bytes(header[1..5].try_into().ok()?) as usize;
    if status != 0 || len != 64 {
        return None;
    }

    let mut key = [0u8; 64];
    stream.read_exact(&mut key).ok()?;
    Some(key)
}

/// Ensures `cfg.conf_path` uses the `p11-kit`-resolved PKCS#11 hardware module
/// for the enrolled smartcard, enforces `cert_policy`, and configures `algorithm` in `mapper digest`.
pub fn sync_pam_pkcs11_conf(
    cfg: &PamPkcs11Config,
    detected_module: Option<&Path>,
) -> Result<(), String> {
    let conf_path = &cfg.conf_path;
    let algo = if cfg.digest_algorithm.trim().is_empty() {
        "sha256"
    } else {
        cfg.digest_algorithm.trim()
    };
    let policy = if cfg.cert_policy.trim().is_empty()
        || cfg.cert_policy == "no_signature"
        || cfg.cert_policy == "none"
    {
        "signature"
    } else {
        cfg.cert_policy.trim()
    };

    if let Ok(existing) = fs::read_to_string(conf_path) {
        let mut updated_lines = Vec::new();
        let mut in_mapper_block = false;
        let mut mapper_has_algorithm = false;

        for line in existing.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.starts_with("mapper ") {
                in_mapper_block = true;
                mapper_has_algorithm = false;
            } else if in_mapper_block && trimmed == "}" {
                if !mapper_has_algorithm {
                    updated_lines.push(format!("    algorithm = \"{algo}\";"));
                }
                in_mapper_block = false;
            }

            if !in_mapper_block
                && let Some(mod_path) = detected_module
                && trimmed.starts_with("module")
                && trimmed.contains('=')
                && !trimmed.contains("internal")
            {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                updated_lines.push(format!("{indent}module = {};", mod_path.display()));
                continue;
            }

            if !in_mapper_block && trimmed.starts_with("cert_policy") && trimmed.contains('=') {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                updated_lines.push(format!("{indent}cert_policy = {policy};"));
                continue;
            }

            if in_mapper_block && trimmed.starts_with("algorithm") && trimmed.contains('=') {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                updated_lines.push(format!("{indent}algorithm = \"{algo}\";"));
                mapper_has_algorithm = true;
                continue;
            }

            updated_lines.push(line.to_string());
        }

        let mut new_content = updated_lines.join("\n");
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        fs::write(conf_path, &new_content)
            .map_err(|e| trf!("Failed to update {0}: {1}", conf_path.display(), e))?;
        let _ = fs::set_permissions(conf_path, fs::Permissions::from_mode(0o644));
        return Ok(());
    }

    let module_str = detected_module
        .map(|p| p.display().to_string())
        .or_else(|| {
            cfg.configured_pam_module
                .as_ref()
                .map(|p| p.display().to_string())
        })
        .or_else(|| {
            crate::config::discover_p11kit_hardware_modules()
                .first()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| cfg.module_path.display().to_string());

    if let Some(parent) = conf_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let content = format!(
        "pam_pkcs11 {{\n\
         \x20 nullok = false;\n\
         \x20 debug = false;\n\
         \x20 quiet = true;\n\
         \x20 use_first_pass = false;\n\
         \x20 try_first_pass = false;\n\
         \x20 use_authtok = false;\n\
         \x20 use_pkcs11_module = active_module;\n\
         \n\
         \x20 pkcs11_module active_module {{\n\
         \x20   module = {module_str};\n\
         \x20   description = \"Active PKCS#11 Hardware Module (p11-kit)\";\n\
         \x20   slot_num = 0;\n\
         \x20   ca_dir = {};\n\
         \x20   crl_dir = {};\n\
         \x20   cert_policy = {policy};\n\
         \x20 }}\n\
         \n\
         \x20 use_mappers = digest;\n\
         \x20 mapper digest {{\n\
         \x20   quiet = true;\n\
         \x20   debug = false;\n\
         \x20   module = internal;\n\
         \x20   algorithm = \"{algo}\";\n\
         \x20   ignorecase = true;\n\
         \x20   mapfile = file://{};\n\
         \x20 }}\n\
         }}\n",
        cfg.ca_dir.display(),
        cfg.crl_dir.display(),
        cfg.digest_mapfile.display()
    );

    fs::write(conf_path, content)
        .map_err(|e| trf!("Failed to write {0}: {1}", conf_path.display(), e))?;
    let _ = fs::set_permissions(conf_path, fs::Permissions::from_mode(0o644));
    Ok(())
}
