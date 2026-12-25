import '../shared/theme.css';
import './settings.css';
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { mount } from '../shared/mount';
import { invoke } from '../shared/tauri';
import { Settings } from './Settings';

/** Render errors used to leave a blank dark window with no trace; report them so
 *  the tray logs the cause and rebuilds the window on the next open. */
class SettingsBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null };

  static getDerivedStateFromError(error: Error) {
    return { error: String(error) };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    void invoke('settings_page_failed', {
      message: `${error}${info.componentStack ? ` ${info.componentStack}` : ''}`,
    }).catch(() => undefined);
  }

  render() {
    if (this.state.error) {
      return <div className="zone"><div className="card error-text">Meshlet 设置渲染失败：{this.state.error}</div></div>;
    }
    return this.props.children;
  }
}

window.addEventListener('error', (event) => {
  void invoke('settings_page_failed', { message: event.message || 'window error' }).catch(() => undefined);
});
window.addEventListener('unhandledrejection', (event) => {
  void invoke('settings_page_failed', { message: String(event.reason) }).catch(() => undefined);
});

mount(<SettingsBoundary><Settings /></SettingsBoundary>);
void invoke('settings_page_ready').catch(() => undefined);
