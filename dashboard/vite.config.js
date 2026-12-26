import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const API_TARGET = "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/health": { target: API_TARGET, changeOrigin: false },
      "/analyze": { target: API_TARGET, changeOrigin: false },
      "/ai": { target: API_TARGET, changeOrigin: false },
      "/detections": { target: API_TARGET, changeOrigin: false },
      "/dashboard": { target: API_TARGET, changeOrigin: false },
      "/alerts": { target: API_TARGET, changeOrigin: false },
      "/reports": { target: API_TARGET, changeOrigin: false },
      "/suppressions": { target: API_TARGET, changeOrigin: false },
      "/demo": { target: API_TARGET, changeOrigin: false },
      "/game": { target: API_TARGET, changeOrigin: false },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/setupTests.js",
  },
});
