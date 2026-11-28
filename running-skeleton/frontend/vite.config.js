import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In dev mode (npm run dev) the UI runs on :5173 and forwards /api to the backend on :8000.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    proxy: { '/api': 'http://127.0.0.1:8000' },
  },
})
