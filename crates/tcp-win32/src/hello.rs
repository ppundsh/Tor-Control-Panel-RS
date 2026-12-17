//! Windows identity verification (Windows Hello: PIN, fingerprint, face) before a
//! protected action. It confirms who is at the computer; it is not an elevation.

use windows::core::HSTRING;
use windows::Foundation::IAsyncOperation;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified,
    Canceled,
    /// Windows Hello is not set up, not present or disabled by policy.
    Unavailable,
    Failed(String),
}

/// Shows the Windows Security dialog over `hwnd` and waits for the answer (call it from
/// a worker thread).
pub fn verify(hwnd: isize, message: &str) -> Verification {
    let run = || -> windows::core::Result<UserConsentVerificationResult> {
        let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        // SAFETY: `hwnd` is the program's top-level window; the call only reads it.
        let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
            interop.RequestVerificationForWindowAsync(HWND(hwnd as *mut core::ffi::c_void), &HSTRING::from(message))?
        };
        op.get()
    };
    match run() {
        Ok(r) if r == UserConsentVerificationResult::Verified => Verification::Verified,
        Ok(r) if r == UserConsentVerificationResult::Canceled => Verification::Canceled,
        Ok(r)
            if r == UserConsentVerificationResult::DeviceNotPresent
                || r == UserConsentVerificationResult::NotConfiguredForUser
                || r == UserConsentVerificationResult::DisabledByPolicy =>
        {
            Verification::Unavailable
        }
        Ok(r) => Verification::Failed(format!("{}", r.0)),
        Err(e) => Verification::Failed(e.message().to_string()),
    }
}
