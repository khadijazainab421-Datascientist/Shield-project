import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// The tests run in jsdom against the source files, with the same `@/` alias
// as the application. No Next.js plugin is needed: Vite transforms the TSX,
// and the components under test are client components.
export default defineConfig({
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["./src/test/setup.ts"],
    // Every test starts from the real implementation of what it does not mock.
    restoreMocks: true,
    unstubEnvs: true,
    unstubGlobals: true,
  },
});
