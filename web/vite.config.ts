import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "./",
  plugins: [react()],
  optimizeDeps: { exclude: ["@relate/relate-wasm"] },
  worker: { format: "es" },
  build: { target: "es2022" },
});
