//! Security keys (FIDO2, e.g. YubiKey) through the Windows WebAuthn API: a credential
//! with the `hmac-secret` extension, whose output for a fixed salt is a 32-byte secret
//! that only the key can produce (it never leaves the key otherwise).
//!
//! Requires WebAuthn API version 3 or later (Windows 10 21H2 / Windows 11).

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{BOOL, HWND};
use windows::Win32::Networking::WindowsWebServices::*;
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};

const RP_ID: PCWSTR = w!("tor-control-panel-rs.local");
const TIMEOUT_MS: u32 = 60_000;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // SAFETY: fills the local buffer.
    let _ = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    b
}

/// Client data in the WebAuthn JSON form (Windows hashes it; nothing checks it later).
fn client_data(kind: &str) -> Vec<u8> {
    let challenge: String = random::<32>().iter().map(|b| format!("{b:02x}")).collect();
    format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://tor-control-panel-rs.local"}}"#).into_bytes()
}

fn error_text(e: windows::core::Error) -> String {
    // NTE_USER_CANCELLED / ERROR_CANCELLED
    if matches!(e.code().0 as u32, 0x8009_0036 | 0x8007_04C7) {
        "canceled".to_string()
    } else {
        e.message().to_string()
    }
}

pub fn supported() -> bool {
    // SAFETY: plain query.
    unsafe { WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_VERSION_3 }
}

/// Registers a new credential on a security key (its PIN, then one touch); returns its id.
pub fn register(hwnd: isize) -> Result<Vec<u8>, String> {
    if !supported() {
        return Err("WebAuthn API too old".into());
    }
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: RP_ID,
        pwszName: w!("Tor Control Panel RS"),
        pwszIcon: PCWSTR::null(),
    };
    let mut uid = random::<16>();
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: uid.len() as u32,
        pbId: uid.as_mut_ptr(),
        pwszName: w!("address-book"),
        pwszIcon: PCWSTR::null(),
        pwszDisplayName: w!("Bookmarks"),
    };
    let mut param = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: &mut param };
    let mut cd = client_data("webauthn.create");
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: cd.len() as u32,
        pbClientDataJSON: cd.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut enable = BOOL::from(true);
    let mut ext = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: std::mem::size_of::<BOOL>() as u32,
        pvExtension: &mut enable as *mut BOOL as *mut core::ffi::c_void,
    };
    let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        Extensions: WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: &mut ext },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    // SAFETY: every pointer refers to a local that outlives the call; the result is
    // read and then freed exactly once.
    unsafe {
        let att = WebAuthNAuthenticatorMakeCredential(HWND(hwnd as *mut core::ffi::c_void), &rp, &user, &params, &client, Some(&opts))
            .map_err(error_text)?;
        let a = &*att;
        let id = std::slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize).to_vec();
        let exts = std::slice::from_raw_parts(a.Extensions.pExtensions, a.Extensions.cExtensions as usize);
        let hmac_ok = exts.iter().any(|e| {
            e.pwszExtensionIdentifier.to_string().is_ok_and(|n| n == "hmac-secret")
                && e.cbExtension as usize >= std::mem::size_of::<BOOL>()
                && !e.pvExtension.is_null()
                && (*(e.pvExtension as *const BOOL)).as_bool()
        });
        WebAuthNFreeCredentialAttestation(Some(att));
        if id.is_empty() || !hmac_ok {
            return Err("the security key does not support hmac-secret".into());
        }
        Ok(id)
    }
}

/// Asks a security key holding one of `credentials` (its PIN, then one touch) for its
/// `hmac-secret`
/// output for `salt`; returns the credential used and the 32-byte secret.
pub fn hmac_secret(hwnd: isize, credentials: &[Vec<u8>], salt: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), String> {
    if !supported() {
        return Err("WebAuthn API too old".into());
    }
    if credentials.is_empty() {
        return Err("no security key registered".into());
    }
    let mut creds: Vec<WEBAUTHN_CREDENTIAL> = credentials
        .iter()
        .map(|c| WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: c.len() as u32,
            pbId: c.as_ptr() as *mut u8,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect();
    let mut salt_buf = *salt;
    let mut hs = WEBAUTHN_HMAC_SECRET_SALT { cbFirst: 32, pbFirst: salt_buf.as_mut_ptr(), cbSecond: 0, pbSecond: std::ptr::null_mut() };
    let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES { pGlobalHmacSalt: &mut hs, ..Default::default() };
    let mut cd = client_data("webauthn.get");
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: cd.len() as u32,
        pbClientDataJSON: cd.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: creds.len() as u32, pCredentials: creds.as_mut_ptr() },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
        pHmacSecretSaltValues: &mut values,
        ..Default::default()
    };
    // SAFETY: as in `register`.
    unsafe {
        let res = WebAuthNAuthenticatorGetAssertion(HWND(hwnd as *mut core::ffi::c_void), RP_ID, &client, Some(&opts))
            .map_err(error_text)?;
        let a = &*res;
        let out = (|| {
            if a.dwVersion < WEBAUTHN_ASSERTION_VERSION_3 || a.pHmacSecret.is_null() {
                return Err("no hmac-secret in the answer".to_string());
            }
            if a.pbAuthenticatorData.is_null()
                || !user_verified(std::slice::from_raw_parts(a.pbAuthenticatorData, a.cbAuthenticatorData as usize))
            {
                return Err("the security key did not verify its PIN".to_string());
            }
            let h = &*a.pHmacSecret;
            if h.cbFirst != 32 || h.pbFirst.is_null() {
                return Err("bad hmac-secret".to_string());
            }
            let mut secret = [0u8; 32];
            secret.copy_from_slice(std::slice::from_raw_parts(h.pbFirst, 32));
            let cred = std::slice::from_raw_parts(a.Credential.pbId, a.Credential.cbId as usize).to_vec();
            Ok((cred, secret))
        })();
        WebAuthNFreeAssertion(res);
        out
    }
}

/// The "user verified" flag (UV, bit 2 of the flags byte after the 32-byte RP id hash) of
/// authenticator data: the key checked its PIN (or fingerprint).
fn user_verified(auth_data: &[u8]) -> bool {
    auth_data.len() >= 37 && auth_data[32] & 0x04 != 0
}

#[cfg(test)]
mod tests {
    use super::user_verified;

    #[test]
    fn uv_flag() {
        let mut d = vec![0u8; 37];
        assert!(!user_verified(&d));
        d[32] = 0x01; // user present only
        assert!(!user_verified(&d));
        d[32] = 0x05;
        assert!(user_verified(&d));
        assert!(!user_verified(&d[..32]));
        assert!(!user_verified(&[]));
    }
}
