import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The e2e suite runs real provers (Kani); give it room.
    testTimeout: 1_200_000,
    hookTimeout: 120_000,
  },
});
