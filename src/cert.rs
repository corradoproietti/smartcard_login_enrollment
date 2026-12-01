use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::i18n::tr;
use crate::trf;

#[derive(Debug, Clone)]
pub struct ParsedCert {
    pub sha1_colon: String,
    pub subject_cn: String,
    pub subject_serial: Option<String>,
    pub organization: Option<String>,
    pub issuer_cn: String,
    pub cert_serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub is_expired: bool,
    pub is_auth_cert: bool,
    pub purpose_label: String,
    pub der_bytes: Vec<u8>,
}

impl ParsedCert {
    pub fn from_der(der: &[u8]) -> Result<Self, String> {
        let sha1_colon = compute_sha256_colon(der);
        let (_, x509) = X509Certificate::from_der(der)
            .map_err(|e| trf!("Failed to parse X.509 certificate: {0}", e))?;

        let default_cert_label = tr("Smartcard Certificate");
        let raw_cn = x509
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .unwrap_or(&default_cert_label)
            .trim()
            .to_string();

        // Check givenName (2.5.4.42) + surname (2.5.4.4) for CNS0 certificates where CN is "<CF>/<CardNumber>.<Hash>"
        let given_name = x509
            .subject()
            .iter_by_oid(&oid_registry::OID_X509_GIVEN_NAME)
            .next()
            .and_then(|a| a.as_str().ok())
            .map(|s| s.trim().to_string());
        let surname = x509
            .subject()
            .iter_by_oid(&oid_registry::OID_X509_SURNAME)
            .next()
            .and_then(|a| a.as_str().ok())
            .map(|s| s.trim().to_string());

        let subject_cn = match (&given_name, &surname) {
            (Some(gn), Some(sn)) if !gn.is_empty() && !sn.is_empty() => format!("{gn} {sn}"),
            _ => raw_cn.clone(),
        };

        // OID 2.5.4.5 is serialNumber (often Fiscal Code / ID on CNS/CMD cards)
        let oid_serial = oid_registry::OID_X509_SERIALNUMBER;
        let mut subject_serial = x509
            .subject()
            .iter_by_oid(&oid_serial)
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(|s| s.trim().to_string());

        if subject_serial.is_none() && raw_cn.contains('/') {
            if let Some(cf_part) = raw_cn.split('/').next() {
                if !cf_part.is_empty() {
                    subject_serial = Some(cf_part.to_string());
                }
            }
        }

        // Also check dnQualifier (2.5.4.46, e.g. AA0000000)
        if let Ok(oid_dnq) = OidType::from(&[2, 5, 4, 46]) {
            if let Some(dnq) = x509
                .subject()
                .iter_by_oid(&oid_dnq)
                .next()
                .and_then(|a| a.as_str().ok())
            {
                let dnq = dnq.trim();
                if !dnq.is_empty() {
                    subject_serial = Some(match subject_serial {
                        Some(existing) => trf!("{0} (Card: {1})", existing, dnq),
                        None => trf!("Card: {0}", dnq),
                    });
                }
            }
        }

        let org = x509
            .subject()
            .iter_organization()
            .next()
            .and_then(|o| o.as_str().ok());
        let ou = x509
            .subject()
            .iter_organizational_unit()
            .next()
            .and_then(|u| u.as_str().ok());

        let organization = match (org, ou) {
            (Some(o), Some(u)) => Some(format!("{o} — {u}")),
            (Some(o), None) => Some(o.to_string()),
            (None, Some(u)) => Some(u.to_string()),
            (None, None) => None,
        };

        let unknown_ca = tr("Unknown CA");
        let issuer_cn = x509
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .unwrap_or(&unknown_ca)
            .to_string();

        let cert_serial_hex = x509.raw_serial_as_string().to_uppercase();

        let validity = x509.validity();
        let not_before = validity
            .not_before
            .to_rfc2822()
            .unwrap_or_else(|_| format!("{}", validity.not_before));
        let not_after = validity
            .not_after
            .to_rfc2822()
            .unwrap_or_else(|_| format!("{}", validity.not_after));
        let is_expired = !validity.is_valid();

        let issuer_lower = issuer_cn.to_lowercase();
        let mut is_firma_digitale = issuer_lower.contains("firma digitale");
        let mut has_client_auth = false;

        if let Ok(Some(ku)) = x509.key_usage() {
            let ku_val = ku.value;
            if ku_val.non_repudiation() && !ku_val.key_encipherment() && !ku_val.key_agreement() {
                is_firma_digitale = true;
            }
        }
        if let Ok(Some(eku)) = x509.extended_key_usage() {
            if eku.value.client_auth || eku.value.any {
                has_client_auth = true;
            }
        }

        let is_auth_cert = has_client_auth || !is_firma_digitale;
        let purpose_label = if is_auth_cert {
            tr("Authentication (CNS / Login)")
        } else {
            tr("Digital Signature")
        };

        Ok(Self {
            sha1_colon,
            subject_cn,
            subject_serial,
            organization,
            issuer_cn,
            cert_serial_hex,
            not_before,
            not_after,
            is_expired,
            is_auth_cert,
            purpose_label,
            der_bytes: der.to_vec(),
        })
    }

    pub fn from_pem_or_der(data: &[u8]) -> Result<Self, String> {
        if let Ok(parsed_pem) = ::pem::parse(data) {
            return Self::from_der(parsed_pem.contents());
        }
        Self::from_der(data)
    }

    pub fn to_pem(&self) -> String {
        let p = ::pem::Pem::new("CERTIFICATE", self.der_bytes.clone());
        ::pem::encode(&p)
    }

    pub fn sha1_clean_hex(&self) -> String {
        normalize_sha1_clean(&self.sha1_colon)
    }

    pub fn legacy_sha1_clean_hex(&self) -> String {
        use sha1::Sha1;
        let mut hasher = Sha1::new();
        hasher.update(&self.der_bytes);
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect()
    }
}

type OidType<'a> = x509_parser::der_parser::oid::Oid<'a>;

pub fn compute_sha256_colon(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    let digest = hasher.finalize();
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn normalize_sha1_colon(input: &str) -> Option<String> {
    let hex_only: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex_only.len() != 64 && hex_only.len() != 40 {
        return None;
    }
    let byte_count = hex_only.len() / 2;
    let bytes: Vec<&str> = (0..byte_count)
        .map(|i| &hex_only[i * 2..i * 2 + 2])
        .collect();
    Some(bytes.join(":"))
}

pub fn normalize_sha1_clean(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Computes an RFC 2104 HMAC-SHA256 integrity tag binding a user's enrolled smartcard digests
/// to the 64-byte hardware-sealed Intel SGX master key.
pub fn compute_sgx_smartcard_mac(
    master_key: &[u8; 64],
    username: &str,
    user_digests: &[String],
) -> String {
    let mut sorted: Vec<String> = user_digests
        .iter()
        .filter_map(|d| normalize_sha1_colon(d))
        .collect();
    sorted.sort();
    sorted.dedup();

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= master_key[i];
        opad[i] ^= master_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(b"SGX-SMARTCARD-BINDING-V1:");
    inner.update(username.as_bytes());
    inner.update(b":");
    inner.update(sorted.join(",").as_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mac = outer.finalize();

    ipad.fill(0);
    opad.fill(0);

    mac.iter().map(|b| format!("{b:02X}")).collect()
}
