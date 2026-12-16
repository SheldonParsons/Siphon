/// Cross-platform native user verification:
/// - macOS: LocalAuthentication (`LAContext`, Touch ID / Apple Watch / Mac password fallback)
/// - Windows: Windows Hello (`UserConsentVerifier`, Face / Fingerprint / PIN)
pub fn verify_user(reason: &str, _parent_hwnd: Option<isize>) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        return verify_macos(reason);
    }
    #[cfg(target_os = "windows")]
    {
        return verify_windows(reason, _parent_hwnd);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = reason;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn verify_macos(reason: &str) -> Result<(), String> {
    use std::ffi::CString;
    unsafe extern "C" {
        fn siphon_macos_biometric_verify(reason_utf8: *const std::ffi::c_char) -> i32;
    }
    let c_reason = CString::new(reason).unwrap_or_else(|_| CString::new("解锁 Siphon").unwrap());
    let code = unsafe { siphon_macos_biometric_verify(c_reason.as_ptr()) };
    match code {
        0 => Ok(()),
        2 => Err("已取消 Touch ID 验证".into()),
        -1 => Err("当前设备未启用 Touch ID 或系统密码验证，请使用主密码解锁".into()),
        _ => Err("Touch ID 验证未通过，请重试或使用主密码解锁".into()),
    }
}

#[cfg(target_os = "windows")]
fn verify_windows(reason: &str, parent_hwnd: Option<isize>) -> Result<(), String> {
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::core::{HSTRING, factory};

    let avail = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .map_err(|e| format!("无法检测 Windows Hello 状态: {e}"))?;

    if avail != UserConsentVerifierAvailability::Available {
        return Err("当前设备未配置 Windows Hello，请使用主密码解锁".into());
    }

    let msg = HSTRING::from(reason);
    let outcome = if let Some(raw_hwnd) = parent_hwnd.filter(|&h| h != 0) {
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| format!("无法拉起 Windows Hello: {e}"))?;
        unsafe {
            interop
                .RequestVerificationForWindowAsync::<IAsyncOperation<UserConsentVerificationResult>>(
                    HWND(raw_hwnd as *mut core::ffi::c_void),
                    &msg,
                )
                .and_then(|op| op.join())
                .map_err(|e| format!("Windows Hello 验证调用失败: {e}"))?
        }
    } else {
        UserConsentVerifier::RequestVerificationAsync(&msg)
            .and_then(|op| op.join())
            .map_err(|e| format!("Windows Hello 验证调用失败: {e}"))?
    };

    match outcome {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => Err("已取消 Windows Hello 验证".into()),
        _ => Err("Windows Hello 验证未通过，请重试或使用主密码解锁".into()),
    }
}
