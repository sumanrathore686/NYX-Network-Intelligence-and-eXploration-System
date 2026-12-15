import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const uiDirectory = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  plugins: [react()],
  publicDir: resolve(uiDirectory, "../exports"),
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    // Parallel jsdom workers pushed the multi-view navigation test past its 5s limit.
    fileParallelism: false,
  },
});
