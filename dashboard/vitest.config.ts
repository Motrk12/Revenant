import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// Component tests run under jsdom; see src/test/setup.ts for the jest-dom matchers.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
  },
})
