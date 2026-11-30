import { defineConfig } from "vitest/config";

export default defineConfig({
  server: {
    fs: { allow: [".", "../../packaging"] },
  },
  test: {
    maxWorkers: 2,
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
