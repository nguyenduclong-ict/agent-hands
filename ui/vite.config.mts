import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const uiRoot = fileURLToPath(new URL(".", import.meta.url));
const isolatedOutput = fileURLToPath(new URL("../ui-build/", import.meta.url));

export default defineConfig({
  root: uiRoot,
  plugins: [react()],
  publicDir: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    port: 1421,
    strictPort: true,
  },
  build: {
    outDir: isolatedOutput,
    emptyOutDir: true,
    sourcemap: true,
  },
});
