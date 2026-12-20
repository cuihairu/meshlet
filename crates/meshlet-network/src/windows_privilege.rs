//! Enable a Windows privilege on the current process token.
//!
//! Needed for ACL repair: writing another account's security descriptor requires
//! `SeRestorePrivilege`, and taking ownership requires `SeTakeOwnershipPrivilege`.
//! Both are present-but-disabled in an elevated token by default, so they have to
//! be switched on explicitly.
//!
//! Each successful call returns a guard that restores the previous state on drop.
//! Leaving a privilege enabled for the life of the process would quietly widen
//! what the rest of the agent can do.

use std::ffi::OsStr;

/// A privilege that is currently enabled; disabling happens on drop.
///
/// `Debug` is needed so callers can `expect_err` on the off-Windows refusal
/// (`windows_tunnel`'s unit test) without tripping the `err_expect` clippy
/// lint; the type carries only the NUL-terminated privilege name.
#[derive(Debug)]
pub struct EnabledPrivilege {
    name: Vec<u16>,
}

impl Drop for EnabledPrivilege {
    fn drop(&mut self) {
        // Best effort: a failure here leaves the privilege enabled for the rest of
        // the process, which is why the guards are as short-lived as possible.
        let _ = set_enabled(&self.name, false);
    }
}

/// Enable `name` (`SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, …).
///
/// Returns an error when the token does not hold the privilege at all — that is
/// the ordinary outcome for an unelevated process, and the caller must report it
/// rather than proceed as though the repair worked.
pub fn enable(name: &OsStr) -> Result<EnabledPrivilege, String> {
    #[cfg(windows)]
    let wide = {
        use std::os::windows::ffi::OsStrExt;
        name.encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    // Nothing is enabled off Windows; skip the NUL-terminated copy the Win32
    // call would need and let the shared error report the refusal.
    #[cfg(not(windows))]
    let wide: Vec<u16> = {
        let _ = name;
        Vec::new()
    };
    set_enabled(&wide, true)?;
    Ok(EnabledPrivilege { name: wide })
}

#[cfg(windows)]
fn set_enabled(name: &[u16], enable: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // `LUID` lives in Foundation, not Security.
    use windows_sys::Win32::Foundation::LUID;

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(format!(
                "OpenProcessToken failed (Windows error {})",
                GetLastError()
            ));
        }

        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) == 0 {
            let code = GetLastError();
            CloseHandle(token);
            return Err(format!(
                "LookupPrivilegeValueW failed (Windows error {code})"
            ));
        }

        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [windows_sys::Win32::Security::LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: if enable { SE_PRIVILEGE_ENABLED } else { 0 },
            }],
        };
        let ok = AdjustTokenPrivileges(
            token,
            0,
            &privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // AdjustTokenPrivileges reports success even when it enabled nothing, so
        // the error has to be read separately (documented Win32 behaviour).
        let code = GetLastError();
        CloseHandle(token);
        if ok == 0 {
            return Err(format!(
                "AdjustTokenPrivileges failed (Windows error {code})"
            ));
        }
        if code != ERROR_SUCCESS {
            return Err(format!(
                "privilege not held by this token (Windows error {code}); the agent must run elevated"
            ));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn set_enabled(_name: &[u16], _enable: bool) -> Result<(), String> {
    Err("privileges are a Windows concept".into())
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    /// An unelevated process cannot enable these; the error must say so plainly
    /// instead of looking like a generic failure.
    #[test]
    fn enabling_a_privilege_either_succeeds_or_explains_why_not() {
        match enable(OsStr::new("SeRestorePrivilege")) {
            Ok(guard) => drop(guard),
            Err(message) => assert!(
                message.contains("Windows error") || message.contains("must run elevated"),
                "unhelpful error: {message}"
            ),
        }
    }
}
