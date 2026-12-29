import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard talks to the Python API; in development Vite proxies /api
// to the API server on port 8000 so no CORS configuration is needed.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
});
