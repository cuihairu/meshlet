//! Direct Windows Registry access for the IP-forwarding precondition.
//!
//! History: `forwarding_enabled` / `ensure_ip_forwarding_sync` used to shell
//! out to `reg.exe`. That worked on a normal desktop but failed under a
//! restricted token (the `reg.exe` child is denied, `os error 5`), so the
//! agent misdiagnosed an already-enabled `IPEnableRouter` as missing and then
//! could not apply a plan. Calling advapi32 in-process removes the dependency
//! on spawning any child process: the query path needs no elevation and the
//! write path reports an explicit insufficient-privileges error when the key
//! is genuinely protected.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_SET_VALUE, REG_DWORD,
};

const TCPIP_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const IP_ENABLE_ROUTER: &str = "IPEnableRouter";

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

/// Read the `IPEnableRouter` DWORD from HKLM without spawning any process.
/// `None` means absent or unreadable — callers treat that as "not satisfied".
pub(super) fn ip_forwarding_enabled() -> Option<bool> {
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(TCPIP_PARAMETERS).as_ptr(),
            0,
            KEY_READ,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return None;
        }

        let mut value_type = REG_DWORD;
        let mut data = [0u8; 4];
        let mut size = data.len() as u32;
        let status = RegQueryValueExW(
            key,
            wide(IP_ENABLE_ROUTER).as_ptr(),
            std::ptr::null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut size,
        );
        let _ = RegCloseKey(key);

        if status != ERROR_SUCCESS || value_type != REG_DWORD || size != 4 {
            return None;
        }
        Some(u32::from_ne_bytes(data) != 0)
    }
}

/// Set `IPEnableRouter = 1` under HKLM in-process. Returns `false` when the
/// write is denied (e.g. unelevated token), letting the caller report an
/// explicit insufficient-privileges error instead of a generic spawn failure.
pub(super) fn enable_ip_forwarding() -> bool {
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(TCPIP_PARAMETERS).as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        ) != ERROR_SUCCESS
        {
            return false;
        }

        let value: u32 = 1;
        let status = RegSetValueExW(
            key,
            wide(IP_ENABLE_ROUTER).as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = RegCloseKey(key);
        status == ERROR_SUCCESS
    }
}
