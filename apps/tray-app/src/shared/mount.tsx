import { StrictMode, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';

/** Mount a page into #root; a missing root is a loud error, not a blank window. */
export function mount(node: ReactNode): void {
  const root = document.getElementById('root');
  if (!root) throw new Error('tray page is missing its #root element');
  createRoot(root).render(<StrictMode>{node}</StrictMode>);
}
