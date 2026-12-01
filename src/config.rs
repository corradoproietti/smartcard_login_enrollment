use std::ffi::CStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::i18n::tr;

#[derive(Debug, Clone)]
pub struct PamPkcs11Config {
    pub conf_path: PathBuf,
    pub module_path: PathBuf,
    pub configured_pam_module: Option<PathBuf>,
    pub module_description: String,
    pub digest_mapfile: PathBuf,
    pub certificates_dir: PathBuf,
    pub ca_dir: PathBuf,
    pub crl_dir: PathBuf,
    pub digest_algorithm: String,
    pub cert_policy: String,
    pub sgx_daemon_socket: PathBuf,
    pub pam_common_auth_path: PathBuf,
    pub pam_common_auth_priority_path: PathBuf,
    pub target_user: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PamAuthStatus {
    pub enabled_in_common_auth: bool,
    pub enabled_in_common_auth_priority: bool,
}

impl PamAuthStatus {
    pub fn is_any_enabled(&self) -> bool {
        self.enabled_in_common_auth || self.enabled_in_common_auth_priority
    }

    pub fn summary_text(&self) -> String {
        match (
            self.enabled_in_common_auth,
            self.enabled_in_common_auth_priority,
        ) {
            (true, true) => tr("Enabled (System Login, Screensaver, Sudo, and Polkit)"),
            (false, true) => tr(
                "Enabled in common-auth-priority (Sudo, Polkit, Screensaver) — not in common-auth",
            ),
            (true, false) => tr("Enabled in common-auth (System Login)"),
            (false, false) => tr("Disabled in PAM (pam_pkcs11.so not configured)"),
        }
    }
}

fn get_cli_arg(flag: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].trim().to_string())
        .filter(|s| !s.is_empty())
}

fn get_param(cli_flag: &str, env_var: &str) -> Option<String> {
    get_cli_arg(cli_flag).or_else(|| {
        std::env::var(env_var)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

/// Dynamically discovers candidate library directories on the host system (multi-arch aware).
pub fn discover_system_lib_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(ld_path) = std::env::var("LD_LIBRARY_PATH") {
        for part in ld_path.split(':').filter(|s| !s.trim().is_empty()) {
            let p = PathBuf::from(part);
            if p.is_dir() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }

    for base in ["/usr/local/lib", "/usr/lib", "/lib", "/usr/lib64", "/lib64"] {
        let base_path = Path::new(base);
        if !base_path.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(base_path) {
            let mut subdirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.contains("-linux-"))
                })
                .collect();
            subdirs.sort();
            for sub in subdirs {
                if !dirs.contains(&sub) {
                    dirs.push(sub);
                }
            }
        }
        let pb = base_path.to_path_buf();
        if !dirs.contains(&pb) {
            dirs.push(pb);
        }
    }

    dirs
}

pub fn find_p11_kit_proxy() -> PathBuf {
    if let Some(custom) = get_param("--pkcs11-module", "SMARTCARD_P11KIT_PROXY") {
        return PathBuf::from(custom);
    }

    for dir in discover_system_lib_dirs() {
        let candidate = dir.join("p11-kit-proxy.so");
        if candidate.exists() {
            return candidate;
        }
    }

    PathBuf::from("p11-kit-proxy.so")
}

/// Discovers individual hardware PKCS#11 modules registered in `p11-kit`,
/// excluding virtual trust stores and keyring modules.
pub fn discover_p11kit_hardware_modules() -> Vec<PathBuf> {
    let config_dirs: Vec<PathBuf> = if let Ok(custom_dirs) = std::env::var("P11_KIT_MODULE_DIRS") {
        custom_dirs
            .split(':')
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .collect()
    } else {
        vec![
            PathBuf::from("/etc/pkcs11/modules"),
            PathBuf::from("/usr/share/p11-kit/modules"),
        ]
    };

    let search_lib_dirs: Vec<PathBuf> = if let Ok(custom_libs) = std::env::var("PKCS11_LIB_DIRS") {
        custom_libs
            .split(':')
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .collect()
    } else {
        let mut v = Vec::new();
        for lib_dir in discover_system_lib_dirs() {
            let p11 = lib_dir.join("pkcs11");
            if p11.is_dir() && !v.contains(&p11) {
                v.push(p11);
            }
        }
        v
    };

    let ignore_patterns: Vec<String> = std::env::var("SMARTCARD_IGNORE_MODULES")
        .unwrap_or_else(|_| "p11-kit-trust,gnome-keyring,sgx_pkcs11".to_string())
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut modules = Vec::new();

    for dir in config_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("module"))
            .collect();
        paths.sort();

        for mod_file in paths {
            let Ok(content) = fs::read_to_string(&mod_file) else {
                continue;
            };
            let mut module_val: Option<String> = None;
            let mut skip = false;

            for line in content.lines() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("module:") {
                    module_val = Some(rest.trim().to_string());
                } else if let Some(rest) = trimmed.strip_prefix("trust-policy:") {
                    if rest.trim().eq_ignore_ascii_case("yes") {
                        skip = true;
                    }
                } else if let Some(rest) = trimmed.strip_prefix("disable-in:") {
                    let lower = rest.to_lowercase();
                    if lower.contains("pam_pkcs11") || lower.contains("p11-kit-proxy") {
                        skip = true;
                    }
                }
            }

            if skip {
                continue;
            }

            let Some(raw_mod) = module_val else {
                continue;
            };
            let raw_lower = raw_mod.to_lowercase();
            if ignore_patterns.iter().any(|pat| raw_lower.contains(pat)) {
                continue;
            }

            let resolved = if Path::new(&raw_mod).is_absolute() {
                let p = PathBuf::from(&raw_mod);
                p.exists().then_some(p)
            } else {
                search_lib_dirs
                    .iter()
                    .map(|d| d.join(&raw_mod))
                    .find(|p| p.exists())
            };

            if let Some(res_path) = resolved
                && !modules.contains(&res_path)
            {
                modules.push(res_path);
            }
        }
    }

    modules
}

fn default_conf_path() -> PathBuf {
    get_param("--config", "SMARTCARD_ENROLL_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/pam_pkcs11/pam_pkcs11.conf"))
}

fn resolve_sgx_daemon_socket() -> PathBuf {
    if let Some(s) = get_param("--sgx-socket", "SGX_FSCRYPT_SOCKET") {
        return PathBuf::from(s);
    }
    PathBuf::from("/run/sgx-fscrypt/daemon.sock")
}

impl Default for PamPkcs11Config {
    fn default() -> Self {
        let conf_path = default_conf_path();
        let base_dir = conf_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/etc/pam_pkcs11"));

        Self {
            conf_path: conf_path.clone(),
            module_path: find_p11_kit_proxy(),
            configured_pam_module: None,
            module_description: tr("System PKCS#11 Framework (p11-kit)"),
            digest_mapfile: base_dir.join("digest_mapping"),
            certificates_dir: base_dir.join("certificates"),
            ca_dir: base_dir.join("cacerts"),
            crl_dir: base_dir.join("crls"),
            digest_algorithm: std::env::var("SMARTCARD_DIGEST_ALGO")
                .unwrap_or_else(|_| "sha256".to_string()),
            cert_policy: std::env::var("SMARTCARD_CERT_POLICY")
                .unwrap_or_else(|_| "signature".to_string()),
            sgx_daemon_socket: resolve_sgx_daemon_socket(),
            pam_common_auth_path: get_param("--pam-common-auth", "SMARTCARD_PAM_COMMON_AUTH")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/etc/pam.d/common-auth")),
            pam_common_auth_priority_path: get_param(
                "--pam-common-auth-priority",
                "SMARTCARD_PAM_COMMON_AUTH_PRIORITY",
            )
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/pam.d/common-auth-priority")),
            target_user: get_param("--user", "SMARTCARD_USER"),
        }
    }
}

impl PamPkcs11Config {
    pub fn load() -> Self {
        let conf_path = default_conf_path();
        Self::load_from_path(&conf_path)
    }

    pub fn reload(&self) -> Self {
        let mut reloaded = Self::load_from_path(&self.conf_path);
        if self.target_user.is_some() {
            reloaded.target_user = self.target_user.clone();
        }
        reloaded
    }

    pub fn load_from_path(conf_path: &Path) -> Self {
        let base_dir = conf_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/etc/pam_pkcs11"));

        let mut cfg = Self {
            conf_path: conf_path.to_path_buf(),
            digest_mapfile: base_dir.join("digest_mapping"),
            certificates_dir: base_dir.join("certificates"),
            ca_dir: base_dir.join("cacerts"),
            crl_dir: base_dir.join("crls"),
            ..Self::default()
        };

        if let Ok(content) = fs::read_to_string(conf_path) {
            let mut in_mapper_block = false;
            for line in content.lines() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                if trimmed.starts_with("mapper ") {
                    in_mapper_block = true;
                } else if in_mapper_block && trimmed == "}" {
                    in_mapper_block = false;
                }

                if let Some(rest) = trimmed.strip_prefix("mapfile") {
                    if let Some(val) = Self::extract_assignment(rest) {
                        let path_str = val.strip_prefix("file://").unwrap_or(&val);
                        cfg.digest_mapfile = PathBuf::from(path_str);
                        if let Some(parent) = cfg.digest_mapfile.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            cfg.certificates_dir = parent.join("certificates");
                        }
                    }
                } else if !in_mapper_block && let Some(rest) = trimmed.strip_prefix("module") {
                    if let Some(val) = Self::extract_assignment(rest)
                        && val != "internal"
                    {
                        cfg.configured_pam_module = Some(PathBuf::from(val));
                    }
                } else if !in_mapper_block && let Some(rest) = trimmed.strip_prefix("ca_dir") {
                    if let Some(val) = Self::extract_assignment(rest) {
                        cfg.ca_dir = PathBuf::from(val);
                    }
                } else if !in_mapper_block && let Some(rest) = trimmed.strip_prefix("crl_dir") {
                    if let Some(val) = Self::extract_assignment(rest) {
                        cfg.crl_dir = PathBuf::from(val);
                    }
                } else if !in_mapper_block && let Some(rest) = trimmed.strip_prefix("cert_policy") {
                    if let Some(val) = Self::extract_assignment(rest) {
                        cfg.cert_policy = val;
                    }
                } else if in_mapper_block && let Some(rest) = trimmed.strip_prefix("algorithm") {
                    if let Some(val) = Self::extract_assignment(rest) {
                        cfg.digest_algorithm = val;
                    }
                }
            }
        }

        // Apply explicit CLI/environment overrides if provided
        if let Some(mapfile) = get_param("--mapfile", "SMARTCARD_MAPFILE") {
            cfg.digest_mapfile = PathBuf::from(mapfile);
        }
        if let Some(certs_dir) = get_param("--certs-dir", "SMARTCARD_CERTS_DIR") {
            cfg.certificates_dir = PathBuf::from(certs_dir);
        }

        cfg
    }

    fn extract_assignment(rest: &str) -> Option<String> {
        let rest = rest.trim();
        let after_eq = rest.strip_prefix('=')?.trim();
        let without_semi = after_eq.trim_end_matches(';').trim();
        let unquoted = without_semi.trim_matches('"').trim();
        if unquoted.is_empty() {
            None
        } else {
            Some(unquoted.to_string())
        }
    }
}

pub fn check_pam_status(cfg: &PamPkcs11Config) -> PamAuthStatus {
    let enabled_in_common_auth = file_has_active_pam_pkcs11(&cfg.pam_common_auth_path);
    let enabled_in_common_auth_priority =
        file_has_active_pam_pkcs11(&cfg.pam_common_auth_priority_path);

    PamAuthStatus {
        enabled_in_common_auth,
        enabled_in_common_auth_priority,
    }
}

fn file_has_active_pam_pkcs11(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    content.lines().any(|line| {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        !trimmed.is_empty() && trimmed.contains("pam_pkcs11.so")
    })
}

pub fn current_username() -> String {
    if let Some(target) = get_param("--user", "SMARTCARD_USER") {
        return target;
    }
    let uid = unsafe { libc::geteuid() };
    unsafe {
        let pwd = libc::getpwuid(uid);
        if !pwd.is_null() && !(*pwd).pw_name.is_null() {
            if let Ok(name) = CStr::from_ptr((*pwd).pw_name).to_str()
                && !name.trim().is_empty()
            {
                return name.trim().to_string();
            }
        }
    }
    if let Ok(user) = std::env::var("USER")
        && !user.trim().is_empty()
    {
        return user;
    }
    if let Ok(user) = std::env::var("LOGNAME")
        && !user.trim().is_empty()
    {
        return user;
    }
    uid.to_string()
}
