import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// In dev, `/api` is proxied to the Rust API so the browser sees a single origin.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8787' } },
})
