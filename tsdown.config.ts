import { defineConfig } from "tsdown";

export default defineConfig({
  entry: ["src/dom/index.ts", "src/vocab/index.ts"],
  sourcemap: true,
  format: ["cjs", "esm"],
  dts: { generator: "tsgo" },
  minify: false,
  target: false,
  platform: "node",
  fixedExtension: false,
  outExtensions({ format }) {
    return format === "cjs"
      ? { js: ".cjs", dts: ".d.cts" }
      : { js: ".js", dts: ".d.ts" };
  },
  tsconfig: "./tsconfig.build.json",
  clean: true,
  outDir: "dist",
});
