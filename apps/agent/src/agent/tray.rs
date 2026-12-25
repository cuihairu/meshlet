//! Data-plane status presentation.
use crate::tray::{TrayState, TrayStatus};

use crate::desktop::{desktop_trigger, DesktopPublish, DesktopTrigger};

impl super::Agent {
    pub fn publish_tray(&self, state: TrayState, virtual_ip: Option<std::net::Ipv4Addr>) {
        let tunnel_alive = matches!(state, TrayState::Online | TrayState::TunnelOnly);
        self.publish_tray_with(state, virtual_ip, true, tunnel_alive);
    }

    /// Publish the tray state together with the real control-channel and
    /// data-plane signals that produced it, so the UI can show separate rows
    /// instead of one compound sentence.
    pub fn publish_tray_with(
        &self,
        state: TrayState,
        virtual_ip: Option<std::net::Ipv4Addr>,
        control_ok: bool,
        tunnel_alive: bool,
    ) {
        let status = TrayStatus::new(
            state,
            self.device_name.as_deref(),
            virtual_ip,
            &self.dataplane.interface,
        )
        .with_details(state.detail_lines(
            self.device_name.as_deref(),
            virtual_ip,
            control_ok,
            tunnel_alive,
        ));
        // Live source first: local IPC / MCP answer from memory, never from a
        // file whose idempotency check may skip rewriting for days.
        self.tray_status.publish(&status);
        if let Err(e) = self.tray.publish(&status) {
            tracing::warn!(
                error = %e,
                state = state.accessible_name(),
                "tray status not published"
            );
        }

        let trigger = desktop_trigger(*self.last_desktop_state.borrow(), state);
        if trigger != DesktopTrigger::Unchanged {
            let env = crate::tray::EnvProbe::from_env();
            let result = self.desktop.borrow_mut().publish(
                &status,
                &env,
                trigger == DesktopTrigger::Changed && self.desktop_config.notifications,
                self.desktop_config.status_notifier_item,
            );
            *self.last_desktop_state.borrow_mut() = Some(state);
            if !matches!(result, DesktopPublish::Published) {
                tracing::debug!(result = ?result, "desktop status not shown");
            }
        }
    }
}
