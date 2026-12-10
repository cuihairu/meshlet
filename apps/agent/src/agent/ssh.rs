//! Best-effort SSH configuration sync.

use meshlet_network::DevicePlan;

impl super::Agent {
    pub(super) fn apply_ssh_sync(&mut self, plan: &DevicePlan) {
        let config = self.ssh_config_sync.clone();
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("."));
        // `target_homes` empty means "the account this process runs as". That is
        // only the human's home when the agent runs in their session. Under the
        // service model it runs as LocalSystem, whose home is the system profile:
        // the fragment would land in `%WINDIR%\system32\config\systemprofile`,
        // where no interactive `ssh` ever reads it. The user's config would then
        // gain an `Include` for a path nothing meaningful fills in.
        //
        // Writing there is still correct behaviour for a *user-session* agent, so
        // this is not an error: it is only worth saying once, clearly, because the
        // symptom (SSH aliases silently missing) has no other visible cause.
        if config.enabled
            && config.target_homes.is_empty()
            && !self.ssh_sync_warned_system_profile_home
            && is_system_profile_home(&home)
        {
            self.ssh_sync_warned_system_profile_home = true;
            tracing::warn!(
                home = %home.display(),
                "ssh_config_sync: running as a system account, so `~` is the system profile. \
                 Set `[ssh_config_sync] target_homes = [\"/home/<user>\"]` to write the fragment \
                 into the interactive user's home; otherwise `ssh <alias>` will not find it."
            );
        }
        let fallback = crate::ssh_sync::self_host(
            self.device_name.as_deref().unwrap_or("meshlet-node"),
            plan.tunnel.address,
        );
        let hosts = plan
            .ssh_config
            .as_ref()
            .map(crate::ssh_sync::hosts_from_plan);
        let status = crate::ssh_sync::sync_homes(
            if config.target_homes.is_empty() {
                std::slice::from_ref(&home)
            } else {
                &config.target_homes
            },
            hosts.as_deref(),
            &fallback,
            config.enabled,
            config.manage_include,
            &self.ssh_sync_status_path,
        );
        if let Some(error) = &status.last_error {
            tracing::warn!(error = %error, "ssh config sync failed");
        }
    }
}

/// Whether `home` is a Windows system-profile directory rather than a person's.
///
/// Matches the LocalSystem / NetworkService homes by path shape instead of by
/// account name, because the agent cannot reliably read its own token's user in
/// every launch context.
fn is_system_profile_home(home: &std::path::Path) -> bool {
    let text = home.to_string_lossy().to_lowercase().replace('/', "\\");
    text.contains("\\system32\\config\\systemprofile")
        || text.contains("\\system32\\config\\networkservice")
        || text.contains("\\windows\\serviceprofiles\\")
}

#[cfg(test)]
mod tests {
    use super::is_system_profile_home;
    use std::path::Path;

    /// The service model runs as LocalSystem, so `~` is the system profile. The
    /// fragment written there is never read by an interactive `ssh`, which is why
    /// the agent warns and asks for `target_homes`.
    #[test]
    fn detects_system_profile_homes() {
        assert!(is_system_profile_home(Path::new(
            r"C:\Windows\system32\config\systemprofile"
        )));
        assert!(is_system_profile_home(Path::new(
            r"C:\WINDOWS\System32\config\systemprofile"
        )));
        assert!(is_system_profile_home(Path::new(
            r"C:\Windows\ServiceProfiles\NetworkService"
        )));
        // Forward slashes appear when the path came from a config value.
        assert!(is_system_profile_home(Path::new(
            "C:/Windows/system32/config/systemprofile"
        )));
    }

    #[test]
    fn accepts_a_real_user_home() {
        assert!(!is_system_profile_home(Path::new(r"C:\Users\admin")));
        assert!(!is_system_profile_home(Path::new("/home/cui")));
        assert!(!is_system_profile_home(Path::new("/root")));
        // A user named "systemprofile" in a normal profile tree is not the
        // LocalSystem profile; the check is anchored on the full path shape.
        assert!(!is_system_profile_home(Path::new(
            r"C:\Users\systemprofile"
        )));
    }
}
