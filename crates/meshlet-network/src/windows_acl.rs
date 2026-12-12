//! Windows ACL policy for the tunnel conf directory: one description,
//! applied in process.
//!
//! The policy — which SIDs, which rights, inheritance or not — is a pure,
//! cross-platform description ([`AclPolicy`]) unit-tested like the rest of the
//! plan layer. [`apply`] writes it to an object's DACL through the Windows
//! security API in the same process: no `icacls` child process, no localized
//! output to decode or classify, and failures come back as a typed Win32
//! error code ([`AclError`]) instead of an exit code parsed out of a message.
//!
//! A DACL that denies everyone also denies `READ_CONTROL`/`WRITE_DAC`, so no
//! later apply can repair it — [`AclError::is_dacl_locked`] recognises that
//! single case and the caller falls back to taking ownership
//! ([`take_ownership`]): `SetNamedSecurityInfoW` with
//! `OWNER_SECURITY_INFORMATION` succeeds for a caller holding
//! `SeRestorePrivilege` (or `SeTakeOwnershipPrivilege`) even when the DACL
//! denies access, and it needs no DACL argument at all. Once this process owns
//! the object it may write the DACL, so [`apply`] runs again and the result
//! matches an object that was never broken.
//!
//! [`apply`] never assembles a DACL from raw SID bytes: it consumes
//! [`AclPolicy`], which stays the single description of the policy — one
//! description, not two free to drift.

/// One ACE the policy puts on the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    /// String SID, locale-independent (e.g. `S-1-5-18` for SYSTEM).
    pub sid: &'static str,
    /// Rights the trustee receives.
    pub access: AclAccess,
    /// Whether children inherit this ACE — `(OI)(CI)` in directory terms.
    pub inherit: bool,
}

/// Rights an entry grants, kept abstract so the policy description stays
/// free of Windows types (this crate's `windows-sys` dependency is
/// target-gated to Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclAccess {
    /// Full control (`FILE_ALL_ACCESS`).
    FullControl,
    /// Read + execute only (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`) —
    /// list and traverse, never write.
    ReadExecute,
}

/// The DACL a tunnel conf object must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclPolicy {
    /// Strip every inherited ACE and write a protected DACL: the object's
    /// rights come from `entries` alone.
    pub strip_inheritance: bool,
    /// The ACEs the object ends up with for the policy's trustees; existing
    /// ACEs of other trustees are preserved unless `strip_inheritance` is
    /// set (a fresh DACL has none).
    pub entries: Vec<AclEntry>,
}

/// `S-1-5-18` — SYSTEM: the tunnel service that reads the conf.
const SYSTEM_SID: &str = "S-1-5-18";
/// `S-1-5-32-544` — Administrators: running `wireguard.exe` elevated.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// `S-1-3-0` — CREATOR OWNER: lets the agent rewrite a conf it created,
/// even if the service account changes.
const CREATOR_OWNER_SID: &str = "S-1-3-0";
/// `S-1-1-0` — Everyone (local users): read + execute only, never write.
const EVERYONE_SID: &str = "S-1-1-0";

impl AclPolicy {
    /// The conf *file* — it holds the private key (ADR-010), and
    /// ProgramData's default inherited ACL is readable by local Users, so
    /// the file itself is what has to be restricted:
    ///
    /// - SYSTEM (`S-1-5-18`) — the tunnel service that reads it;
    /// - Administrators (`S-1-5-32-544`) — running `wireguard.exe` elevated;
    /// - CREATOR OWNER (`S-1-3-0`) — lets the agent rewrite a conf it
    ///   created, even if the service account changes.
    ///
    /// Inheritance is stripped: regular users cannot read this file. SIDs
    /// stay in string form so a localized Windows cannot fail to resolve
    /// names, and no `(OI)(CI)` flags are granted because a file has no
    /// children.
    pub fn conf_file() -> Self {
        Self {
            strip_inheritance: true,
            entries: vec![
                AclEntry {
                    sid: SYSTEM_SID,
                    access: AclAccess::FullControl,
                    inherit: false,
                },
                AclEntry {
                    sid: ADMINISTRATORS_SID,
                    access: AclAccess::FullControl,
                    inherit: false,
                },
                AclEntry {
                    sid: CREATOR_OWNER_SID,
                    access: AclAccess::FullControl,
                    inherit: false,
                },
            ],
        }
    }

    /// The conf *directory*: readable and listable by local users, writable
    /// only by SYSTEM and Administrators.
    ///
    /// Deliberately **not** locked down the way the conf file is. ZeroTier's
    /// `C:\ProgramData\ZeroTier\One` shows why: its directory keeps the
    /// ordinary inherited `Everyone:(RX)` and only `identity.secret` is
    /// restricted. A locked directory buys almost nothing — the conf
    /// filename is fixed and public — while costing a great deal: changing
    /// an ACL needs `WRITE_DAC`, so a directory whose DACL denies everyone
    /// cannot be inspected *or* repaired, and every reconcile round then
    /// fails forever. That is exactly what happened in the field.
    ///
    /// So: local users may enumerate the directory (safe — the private key
    /// file inside is unreadable), and only SYSTEM/Administrators may
    /// create or delete entries. `Everyone` gets read + execute, never
    /// write. Inheritance from ProgramData is left in place on purpose, so
    /// the machine's normal read surface remains.
    pub fn conf_dir() -> Self {
        Self {
            strip_inheritance: false,
            entries: vec![
                AclEntry {
                    sid: SYSTEM_SID,
                    access: AclAccess::FullControl,
                    inherit: true,
                },
                AclEntry {
                    sid: ADMINISTRATORS_SID,
                    access: AclAccess::FullControl,
                    inherit: true,
                },
                AclEntry {
                    sid: EVERYONE_SID,
                    access: AclAccess::ReadExecute,
                    inherit: true,
                },
            ],
        }
    }
}

/// Why applying a policy failed: the API call that failed, the object it
/// was applied to, and the Win32 error code (locale-independent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclError {
    /// What failed, e.g. `SetNamedSecurityInfoW for C:\ProgramData\meshlet`.
    pub context: String,
    /// Win32 error code (API return value / `GetLastError`).
    pub code: u32,
}

impl std::fmt::Display for AclError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (Windows error {})", self.context, self.code)
    }
}

impl std::error::Error for AclError {}

impl AclError {
    /// Whether the failure means the DACL itself denies access — the one
    /// failure that cannot be fixed by retrying: tightening an ACL requires
    /// `WRITE_DAC`, and a DACL that grants nobody denies `READ_CONTROL` too,
    /// so every later attempt fails the same way. `5` is
    /// `ERROR_ACCESS_DENIED`, a numeric code rather than a localized
    /// message, so this classification cannot break with the system
    /// language.
    pub fn is_dacl_locked(&self) -> bool {
        self.code == 5 // ERROR_ACCESS_DENIED
    }
}

/// Apply `policy` to the DACL of `path`, in process.
///
/// Two shapes, both driven by the same description:
///
/// - `strip_inheritance`: the new DACL is built from `entries` alone and
///   written as a *protected* DACL (no inherited ACEs survive — the file's
///   policy);
/// - otherwise the current DACL is read first, so inherited ACEs are
///   preserved and only the policy's trustees are replaced — an idempotent
///   re-apply (the directory's policy).
///
/// Failures carry the Win32 error code, which is language-independent.
#[cfg(windows)]
pub fn apply(path: &std::path::Path, policy: &AclPolicy) -> Result<(), AclError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, NO_INHERITANCE, OBJECT_INHERIT_ACE,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    };

    /// Allocation owned by `LocalFree` (string-SID buffers, the rebuilt
    /// ACL, the retrieved security descriptor).
    struct LocalAlloc(*mut core::ffi::c_void);
    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let context = |step: &str| format!("{step} for {}", path.display());

    // Resolve every policy SID to a binary SID. The policy keeps string
    // SIDs so it stays locale-independent and testable off Windows; the
    // conversion itself is a system API, not hand-parsed bytes.
    let mut access: Vec<EXPLICIT_ACCESS_W> = Vec::with_capacity(policy.entries.len());
    let mut _sid_allocations: Vec<LocalAlloc> = Vec::with_capacity(policy.entries.len());
    for entry in &policy.entries {
        let mut sid: PSID = std::ptr::null_mut();
        let sid_wide: Vec<u16> = entry.sid.encode_utf16().chain(std::iter::once(0)).collect();
        if unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut sid) } == 0 {
            return Err(AclError {
                context: context(&format!("convert SID {}", entry.sid)),
                code: unsafe { GetLastError() },
            });
        }
        _sid_allocations.push(LocalAlloc(sid));
        access.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: match entry.access {
                AclAccess::FullControl => FILE_ALL_ACCESS,
                AclAccess::ReadExecute => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            },
            // `SET_ACCESS` replaces the trustee's existing ACE — the
            // idempotent re-apply shape: re-running converges instead of
            // piling up duplicate grants.
            grfAccessMode: SET_ACCESS,
            grfInheritance: if entry.inherit {
                CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
            } else {
                NO_INHERITANCE
            },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                // For `TRUSTEE_IS_SID` the name field carries the binary
                // SID pointer, not a string.
                ptstrName: sid.cast(),
            },
        });
    }

    // Keeping the current DACL lets inherited ACEs survive while the
    // policy's trustees are replaced; stripping inheritance starts from a
    // DACL of the policy alone.
    let (old_dacl, descriptor): (*const windows_sys::Win32::Security::ACL, Option<LocalAlloc>) =
        if policy.strip_inheritance {
            (std::ptr::null(), None)
        } else {
            let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let status = unsafe {
                GetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut sd,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(AclError {
                    context: context("GetNamedSecurityInfoW"),
                    code: status,
                });
            }
            // The DACL pointer aliases this descriptor, so the descriptor must
            // outlive `SetEntriesInAclW`.
            let descriptor = (!sd.is_null()).then_some(LocalAlloc(sd));
            (dacl, descriptor)
        };

    let mut new_dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let status = unsafe {
        SetEntriesInAclW(
            access.len() as u32,
            access.as_ptr(),
            old_dacl,
            &mut new_dacl,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(AclError {
            context: context("SetEntriesInAclW"),
            code: status,
        });
    }
    let new_acl = LocalAlloc(new_dacl.cast());

    let mut security_info = DACL_SECURITY_INFORMATION;
    if policy.strip_inheritance {
        security_info |= PROTECTED_DACL_SECURITY_INFORMATION;
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            security_info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(AclError {
            context: context("SetNamedSecurityInfoW"),
            code: status,
        });
    }
    // Keep every LocalAlloc alive until the API calls above are done.
    drop(descriptor);
    drop(new_acl);
    drop(_sid_allocations);
    Ok(())
}

#[cfg(not(windows))]
pub fn apply(_path: &std::path::Path, _policy: &AclPolicy) -> Result<(), AclError> {
    Err(AclError {
        context: "ACL application is a Windows concept".into(),
        code: 0,
    })
}

/// Take ownership of `path` for the current user (SYSTEM for the service).
///
/// Requires `SeRestorePrivilege` or `SeTakeOwnershipPrivilege`; the caller
/// enables them first ([`crate::windows_privilege`]). On success the caller
/// still has to apply the intended ACL — this only makes that possible.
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

    // A null owner SID means "the caller's own token", which is what makes
    // this work without first looking up a SID.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The conf file is the secret: inheritance stripped, exactly three
    /// SIDs with full control, no inheritance flags (a file has no
    /// children), and Everyone must never appear.
    #[test]
    fn conf_file_policy_is_three_sids_with_inheritance_stripped() {
        let policy = AclPolicy::conf_file();
        assert!(
            policy.strip_inheritance,
            "inherited ACEs must go: the default ProgramData ACL is readable by local Users"
        );
        let sids: Vec<&str> = policy.entries.iter().map(|entry| entry.sid).collect();
        assert_eq!(
            sids,
            [SYSTEM_SID, ADMINISTRATORS_SID, CREATOR_OWNER_SID],
            "SYSTEM, Administrators and the creator get full control"
        );
        assert!(policy
            .entries
            .iter()
            .all(|entry| entry.access == AclAccess::FullControl));
        assert!(
            policy.entries.iter().all(|entry| !entry.inherit),
            "a file has no children to inherit"
        );
        assert!(
            !sids.contains(&EVERYONE_SID),
            "Everyone must never be granted access to the private key: {policy:?}"
        );
    }

    /// The directory stays readable and listable, and keeps its
    /// inheritance — the deliberate difference from the file.
    ///
    /// A fully locked directory blocks ACL changes themselves, so a damaged
    /// ACL can neither be inspected nor repaired and every reconcile round
    /// fails forever (observed in the field). The secret is the file, not
    /// the listing.
    #[test]
    fn conf_dir_policy_stays_readable_but_not_writable() {
        let policy = AclPolicy::conf_dir();
        assert!(
            !policy.strip_inheritance,
            "inheritance must be kept so the machine's normal read surface remains"
        );
        let everyone = policy
            .entries
            .iter()
            .find(|entry| entry.sid == EVERYONE_SID)
            .expect("local users may list and traverse the directory");
        assert_eq!(
            everyone.access,
            AclAccess::ReadExecute,
            "local users may read and execute, never write: {policy:?}"
        );
        assert!(everyone.inherit, "(OI)(CI) so children are covered too");
        for sid in [SYSTEM_SID, ADMINISTRATORS_SID] {
            let entry = policy
                .entries
                .iter()
                .find(|entry| entry.sid == sid)
                .unwrap_or_else(|| panic!("{sid} must keep full control"));
            assert_eq!(entry.access, AclAccess::FullControl);
            assert!(entry.inherit);
        }
    }

    /// Only access-denied is treated as a locked DACL; any other failure
    /// must be reported as-is instead of triggering the privilege-raising
    /// repair path.
    #[test]
    fn only_access_denied_counts_as_a_locked_dacl() {
        assert!(AclError {
            context: String::new(),
            code: 5 // ERROR_ACCESS_DENIED
        }
        .is_dacl_locked());
        assert!(!AclError {
            context: String::new(),
            code: 2 // ERROR_FILE_NOT_FOUND
        }
        .is_dacl_locked());
        assert!(!AclError {
            context: String::new(),
            code: 87 // ERROR_INVALID_PARAMETER
        }
        .is_dacl_locked());
    }

    /// Off Windows the apply primitive compiles to a plain refusal; it must
    /// not fabricate a successful tightening the caller could rely on.
    #[cfg(not(windows))]
    #[test]
    fn applying_an_acl_off_windows_is_refused() {
        let error = apply(
            std::path::Path::new(r"C:\ProgramData\meshlet"),
            &AclPolicy::conf_dir(),
        )
        .err()
        .expect("ACL application is Windows-only");
        assert!(error.context.contains("Windows concept"), "{error}");
    }
}
