use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::object::{Attribute, AttributeInfo, AttributeType, ObjectClass};

use crate::cert::ParsedCert;
use crate::trf;

/// Global mutex to ensure C_Initialize / C_Finalize on p11-kit-proxy.so are never called concurrently
static PKCS11_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct TokenCertificate {
    pub pkcs11_label: String,
    pub pkcs11_id_hex: String,
    pub parsed: ParsedCert,
}

#[derive(Debug, Clone)]
pub struct DetectedCard {
    pub slot_id: u64,
    pub reader_description: String,
    pub token_label: String,
    pub manufacturer: String,
    pub model: String,
    pub token_serial: String,
    pub pin_locked: bool,
    pub pin_final_try: bool,
    pub pin_count_low: bool,
    pub certificates: Vec<TokenCertificate>,
}

#[derive(Debug, Clone)]
pub struct Pkcs11ScanResult {
    pub module_loaded: bool,
    pub module_error: Option<String>,
    pub reader_slots_count: usize,
    pub cards: Vec<DetectedCard>,
}

/// Counts physical PC/SC smartcard readers connected to the system
fn count_pcsc_readers() -> Option<usize> {
    use pcsc::{Context, Scope};
    let ctx = Context::establish(Scope::User).ok()?;
    let mut buf = vec![0u8; 2048];
    let readers = ctx.list_readers(&mut buf).ok()?;
    Some(readers.count())
}

fn is_virtual_non_smartcard_token(
    reader_description: &str,
    token_label: &str,
    manufacturer: &str,
    model: &str,
) -> bool {
    let reader_l = reader_description.to_lowercase();
    let label_l = token_label.to_lowercase();
    let mfg_l = manufacturer.to_lowercase();
    let model_l = model.to_lowercase();

    if model_l.contains("p11-kit-trust")
        || mfg_l.contains("pkcs#11 kit")
        || label_l == "system trust"
        || label_l == "default trust"
        || model_l.contains("sgx")
        || reader_l.contains("intel sgx")
        || label_l.contains("sgx-biometric")
        || mfg_l.contains("gnome")
        || label_l.contains("gnome2 key")
        || label_l.contains("secret service")
    {
        return true;
    }

    false
}

pub fn scan_smartcards(module_path: &Path) -> Pkcs11ScanResult {
    let _guard = PKCS11_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let pcsc_readers = count_pcsc_readers();

    if !module_path.exists() {
        return Pkcs11ScanResult {
            module_loaded: false,
            module_error: Some(trf!(
                "PKCS#11 framework module not found: {0}",
                module_path.display()
            )),
            reader_slots_count: pcsc_readers.unwrap_or(0),
            cards: Vec::new(),
        };
    }

    let pkcs11 = match Pkcs11::new(module_path) {
        Ok(p) => p,
        Err(e) => {
            return Pkcs11ScanResult {
                module_loaded: false,
                module_error: Some(trf!(
                    "Failed to load PKCS#11 framework ({0}): {1}",
                    module_path.display(),
                    e
                )),
                reader_slots_count: pcsc_readers.unwrap_or(0),
                cards: Vec::new(),
            };
        }
    };

    if let Err(e) = pkcs11.initialize(CInitializeArgs::OsThreads) {
        return Pkcs11ScanResult {
            module_loaded: false,
            module_error: Some(trf!("Failed to initialize PKCS#11 framework: {0}", e)),
            reader_slots_count: pcsc_readers.unwrap_or(0),
            cards: Vec::new(),
        };
    }

    let result = scan_initialized(&pkcs11, pcsc_readers);
    let _ = pkcs11.finalize();
    result
}

fn scan_initialized(pkcs11: &Pkcs11, pcsc_readers: Option<usize>) -> Pkcs11ScanResult {
    let token_slots = match pkcs11.get_slots_with_token() {
        Ok(s) => s,
        Err(e) => {
            return Pkcs11ScanResult {
                module_loaded: true,
                module_error: Some(trf!("Failed to read PKCS#11 slots: {0}", e)),
                reader_slots_count: pcsc_readers.unwrap_or(0),
                cards: Vec::new(),
            };
        }
    };

    let mut raw_cards = Vec::new();

    for slot in token_slots {
        let reader_description = pkcs11
            .get_slot_info(slot)
            .map(|info| info.slot_description().trim().to_string())
            .unwrap_or_else(|_| trf!("Slot {0}", u64::from(slot)));

        let Ok(token_info) = pkcs11.get_token_info(slot) else {
            continue;
        };

        let token_label = token_info.label().trim().to_string();
        let manufacturer = token_info.manufacturer_id().trim().to_string();
        let model = token_info.model().trim().to_string();
        let token_serial = token_info.serial_number().trim().to_string();

        if is_virtual_non_smartcard_token(&reader_description, &token_label, &manufacturer, &model)
        {
            continue;
        }

        let pin_locked = token_info.user_pin_locked();
        let pin_final_try = token_info.user_pin_final_try();
        let pin_count_low = token_info.user_pin_count_low();

        let mut certificates = Vec::new();

        if let Ok(session) = pkcs11.open_ro_session(slot) {
            if let Ok(objects) = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
            {
                for obj in objects {
                    let der_value = safe_get_bytes_attr(&session, obj, AttributeType::Value);
                    let label_bytes = safe_get_bytes_attr(&session, obj, AttributeType::Label);
                    let id_bytes = safe_get_bytes_attr(&session, obj, AttributeType::Id);

                    let label_str = label_bytes
                        .map(|l| String::from_utf8_lossy(&l).trim().to_string())
                        .unwrap_or_default();
                    let id_hex = id_bytes
                        .map(|id| {
                            id.iter()
                                .map(|b| format!("{b:02X}"))
                                .collect::<Vec<_>>()
                                .join(":")
                        })
                        .unwrap_or_default();

                    if let Some(der) = der_value {
                        if let Ok(parsed) = ParsedCert::from_der(&der) {
                            certificates.push(TokenCertificate {
                                pkcs11_label: label_str,
                                pkcs11_id_hex: id_hex,
                                parsed,
                            });
                        }
                    }
                }
            }
        }

        if certificates.is_empty() {
            continue;
        }

        certificates.sort_by_key(|c| (!c.parsed.is_auth_cert, c.parsed.subject_cn.clone()));

        raw_cards.push(DetectedCard {
            slot_id: u64::from(slot),
            reader_description,
            token_label,
            manufacturer,
            model,
            token_serial,
            pin_locked,
            pin_final_try,
            pin_count_low,
            certificates,
        });
    }

    // Deduplicate cards when multiple PKCS#11 modules in p11-kit expose the same physical smartcard
    raw_cards.sort_by_key(|c| {
        (
            c.pin_locked,
            c.model.to_lowercase().contains("emulated"),
            std::cmp::Reverse(c.certificates.len()),
            c.slot_id,
        )
    });

    let mut seen_cert_sha1s: HashSet<String> = HashSet::new();
    let mut cards: Vec<DetectedCard> = Vec::new();

    for card in raw_cards {
        let card_sha1s: Vec<String> = card
            .certificates
            .iter()
            .map(|tc| tc.parsed.sha1_colon.to_uppercase())
            .collect();

        let all_already_seen =
            !card_sha1s.is_empty() && card_sha1s.iter().all(|s| seen_cert_sha1s.contains(s));
        if all_already_seen {
            continue;
        }

        for s in card_sha1s {
            seen_cert_sha1s.insert(s);
        }
        cards.push(card);
    }

    let reader_slots_count = pcsc_readers.unwrap_or(cards.len());

    Pkcs11ScanResult {
        module_loaded: true,
        module_error: None,
        reader_slots_count,
        cards,
    }
}

fn safe_get_bytes_attr(
    session: &cryptoki::session::Session,
    obj: cryptoki::object::ObjectHandle,
    attr_type: AttributeType,
) -> Option<Vec<u8>> {
    let info_list = session.get_attribute_info(obj, &[attr_type]).ok()?;
    let Some(AttributeInfo::Available(size)) = info_list.first() else {
        return None;
    };
    if *size == 0 || *size > 64 * 1024 {
        return None;
    }

    let attrs = session.get_attributes(obj, &[attr_type]).ok()?;
    for attr in attrs {
        match attr {
            Attribute::Value(v) => return Some(v),
            Attribute::Label(l) => return Some(l),
            Attribute::Id(id) => return Some(id),
            _ => {}
        }
    }
    None
}

/// Probes individual hardware PKCS#11 modules registered in `p11-kit` and returns the
/// specific `.so` module path that cleanly recognizes the smartcard containing `target_sha1_colon`
/// without failing `C_GetTokenInfo` on any present slot (as required by `pam_pkcs11.so`).
pub fn resolve_pkcs11_module_for_cert(target_sha1_colon: &str) -> Option<PathBuf> {
    let target_upper = target_sha1_colon.trim().to_uppercase();
    let candidates = crate::config::discover_p11kit_hardware_modules();
    let _guard = PKCS11_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    for candidate in candidates {
        let Ok(pkcs11) = Pkcs11::new(&candidate) else {
            continue;
        };
        if pkcs11.initialize(CInitializeArgs::OsThreads).is_err() {
            continue;
        }

        let mut all_slots_valid = true;
        let mut found_cert = false;

        if let Ok(slots) = pkcs11.get_slots_with_token() {
            for slot in slots {
                if pkcs11.get_token_info(slot).is_err() {
                    all_slots_valid = false;
                    break;
                }
                if let Ok(session) = pkcs11.open_ro_session(slot)
                    && let Ok(objects) =
                        session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
                {
                    for obj in objects {
                        if let Some(der) = safe_get_bytes_attr(&session, obj, AttributeType::Value)
                            && let Ok(parsed) = ParsedCert::from_der(&der)
                            && parsed.sha1_colon.to_uppercase() == target_upper
                        {
                            found_cert = true;
                        }
                    }
                }
            }
        }

        let _ = pkcs11.finalize();

        if all_slots_valid && found_cert {
            return Some(candidate);
        }
    }

    None
}
