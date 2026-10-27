import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Phase 1 demo: no backend and no proxy. src/mock/mockApi.ts answers every /api call in the browser.
// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
  },
})
