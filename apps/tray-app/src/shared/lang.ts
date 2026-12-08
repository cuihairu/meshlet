export type Lang = 'zh' | 'en';

/** Same rule the legacy pages use: explicit choice in localStorage, else the UI language. */
export function currentLang(): Lang {
  const stored = localStorage.getItem('meshlet-lang');
  if (stored === 'zh' || stored === 'en') return stored;
  return navigator.language.startsWith('zh') ? 'zh' : 'en';
}

/**
 * Build a typed dictionary: the English table defines the keys and every
 * other language must provide exactly the same keys (a missing or extra key
 * is a compile error).
 */
export function dictionary<T extends Record<string, string>>(tables: {
  en: T;
  zh: { [K in keyof T]: string };
}): (lang: Lang) => T {
  return (lang) => (lang === 'zh' ? (tables.zh as T) : tables.en);
}
