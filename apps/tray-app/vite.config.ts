import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Multi-page build: one HTML entry per Tauri window (WebviewUrl::App names).
// Pages not yet migrated to React live in public/ and are copied verbatim, so
// the window file names Tauri loads never change during the migration.
export default defineConfig({
  plugins: [react()],
  base: './',
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    rollupOptions: {
      input: {
        'exit-guard': resolve(import.meta.dirname, 'exit-guard.html'),
        popup: resolve(import.meta.dirname, 'popup.html'),
        index: resolve(import.meta.dirname, 'index.html'),
      },
    },
  },
});
