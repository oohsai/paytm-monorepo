import next from "eslint-config-next/core-web-vitals";

export default [
  { ignores: ["**/.next/**", "**/node_modules/**", "**/next-env.d.ts"] },
  ...next,
  { settings: { next: { rootDir: ["apps/*/"] } } },
  { files: ["**/*.config.{js,mjs}"], rules: { "import/no-anonymous-default-export": "off" } },
];
