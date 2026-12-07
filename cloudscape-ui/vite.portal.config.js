import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { renameSync } from 'node:fs'

// The portal is a normal multi-asset SPA served by the backend (index.html + assets/). The report
// build (vite.config.js) stays a single file.
export default defineConfig({
  plugins: [
    react(),
    {
      name: 'portal-index',
      closeBundle() {
        try { renameSync('dist-portal/portal.html', 'dist-portal/index.html') } catch (error) { /* already renamed */ }
      },
    },
  ],
  build: { outDir: 'dist-portal', emptyOutDir: true, rollupOptions: { input: 'portal.html' } },
})
