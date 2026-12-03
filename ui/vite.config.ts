import tailwindcss from "@tailwindcss/vite";
import vue from "@vitejs/plugin-vue";
import { URL, fileURLToPath } from "node:url";
import Icons from "unplugin-icons/vite";
import { defineConfig } from "vitest/config";

/**
 * ~icons/* modules have no side effects; without this rollup bundles every icon listed in
 * src/icons.ts, including the unused ones.
 */
function iconsTreeShaking() {
    return {
        name: "icons-tree-shaking",
        enforce: "post" as const,
        transform(code: string, id: string) {
            if (id.includes("~icons/")) {
                return { code, map: null, moduleSideEffects: false };
            }
        },
    };
}

// The daemon serves the built files; in development the API is proxied so cookies stay same-origin.
const api = process.env.GOZARGAH_DEV_API ?? "http://127.0.0.1:7878";

export default defineConfig({
    plugins: [
        vue(),
        tailwindcss(),
        // no auto-import: icons only come from src/icons.ts
        Icons({ compiler: "vue3" }),
        iconsTreeShaking(),
    ],
    resolve: {
        alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
    },
    server: {
        host: "127.0.0.1",
        port: 5173,
        strictPort: true,
        fs: { allow: [".", "../design"] },
        proxy: {
            "/api": { target: api, changeOrigin: false, ws: true },
        },
    },
    // the logo test compares the component with the designer's SVG in ../design (outside the project root)
    build: { target: "es2022", sourcemap: false },
    test: {
        environment: "jsdom",
        include: ["src/**/*.test.ts"],
    },
});
