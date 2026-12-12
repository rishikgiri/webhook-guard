import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/coverage/**",
      "**/node_modules/**",
      "packages/docs/.vitepress/cache/**"
    ]
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    // Plain Node.js scripts.
    files: ["**/scripts/**/*.mjs"],
    languageOptions: {
      globals: { console: "readonly", process: "readonly" }
    }
  },
  {
    // CommonJS consumer fixture: `import = require` is what it exists to test.
    files: ["**/tests/package/*.cts"],
    rules: { "@typescript-eslint/no-require-imports": "off" }
  }
);
