import { useEffect, useRef, useState } from 'react';
import { invoke } from '../shared/tauri';
import { currentLang, dictionary } from '../shared/lang';

const texts = dictionary({
  en: {
    hint: 'Quit password is enabled. Enter the password to quit Meshlet.',
    ok: 'Quit',
    cancel: 'Cancel',
    wrong: 'Wrong password, try again',
    failed: 'Verification failed: ',
  },
  zh: {
    hint: '退出密码保护已开启，请输入密码以退出 Meshlet',
    ok: '退出',
    cancel: '取消',
    wrong: '密码不对，请重试',
    failed: '验证失败: ',
  },
});

export function ExitGuard() {
  const t = texts(currentLang());
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    input.current?.focus();
  }, []);

  async function confirmQuit() {
    try {
      // On a match the host calls app.exit(0); the window dies with the process.
      await invoke('verify_exit_guard', { password });
    } catch (e) {
      setError(String(e).includes('wrong password') ? t.wrong : t.failed + String(e));
      setPassword('');
      input.current?.focus();
    }
  }

  return (
    <div className="guard">
      <div className="hint">{t.hint}</div>
      <input
        ref={input}
        type="password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') void confirmQuit();
        }}
      />
      <div className="actions">
        <button className="btn btn-primary" onClick={() => void confirmQuit()}>
          {t.ok}
        </button>
        <button className="btn btn-secondary" onClick={() => void invoke('dismiss_window').catch(console.error)}>
          {t.cancel}
        </button>
      </div>
      {error && <div className="err">{error}</div>}
    </div>
  );
}
