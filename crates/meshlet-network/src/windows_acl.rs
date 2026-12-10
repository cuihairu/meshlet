//! Recover a file or directory whose DACL denies access to everyone.
//!
//! The normal path tightens the tunnel conf directory with `icacls`. That works
//! while the DACL still grants access. Once it does not — an interrupted tighten, a
//! hand-edited ACL, a restore that lost the ACEs — `icacls` fails too, because
//! changing a DACL needs `WRITE_DAC`, and a DACL that grants nobody denies that
//! along with everything else. The object then stays broken forever and the agent
//! fails every reconcile round with `icacls … failed (exit 5)`.
//!
//! The recovery primitive is **taking ownership**, not writing an ACL by hand:
//! `SetNamedSecurityInfoW` with `OWNER_SECURITY_INFORMATION` succeeds for a caller
//! holding `SeRestorePrivilege` (or `SeTakeOwnershipPrivilege`) even when the DACL
//! denies access, and it needs no DACL argument at all. Once this process owns the
//! object it may write the DACL, so the ordinary `icacls` path runs again and the
//! result matches an object that was never broken.
//!
//! Writing a hand-built DACL here would duplicate `restrict_dir_acl_args` in raw
//! SID bytes — two descriptions of the same policy, free to drift. One description,
//! two ways of applying it, is the whole point.

/// Take ownership of `path` for the current user (SYSTEM for the service).
///
/// Requires `SeRestorePrivilege` or `SeTakeOwnershipPrivilege`; the caller enables
/// them first ([`crate::windows_privilege`]). On success the caller still has to
/// apply the intended ACL — this only makes that possible.
#[cfg(windows)]
pub fn take_ownership(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // A null owner SID means "the caller's own token", which is what makes this
    // work without first looking up a SID.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW(owner) failed (Windows error {status})"
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn take_ownership(_path: &std::path::Path) -> Result<(), String> {
    Err("ownership is a Windows concept".into())
}
