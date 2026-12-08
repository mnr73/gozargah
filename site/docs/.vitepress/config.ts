import { defineConfig } from "vitepress";

const base = process.env.DOCS_BASE ?? "/gozargah/";

// One list drives both languages. Add a page here and create docs/guide/<name>.md + docs/en/guide/<name>.md.
const pages: Array<[string, string, string]> = [
    ["index", "Introduction", "معرفی"],
    ["install", "Install", "نصب"],
    ["quickstart", "Quick start", "شروع سریع"],
    ["rules", "Rules and profiles", "قانون‌ها و پروفایل‌ها"],
    ["traffic", "Traffic Monitor", "مانیتور ترافیک"],
    ["containers", "Containers (Docker)", "کانتینرها (Docker)"],
    ["dns", "DNS and leak protection", "DNS و محافظت از نشت"],
    ["server", "Running on a server", "اجرا روی سرور"],
    ["cli", "Command line", "خط فرمان"],
    ["config", "Settings reference", "مرجع تنظیمات"],
    ["troubleshooting", "Troubleshooting", "عیب‌یابی"],
    ["limits", "Limits and safety", "محدودیت‌ها و ایمنی"],
    ["ai-skill", "AI agent skill", "اسکیل ایجنت هوش مصنوعی"]
];

const sidebar = (p: string, fa: boolean) => ({
    [`${p}/guide/`]: [
        {
            text: fa ? "راهنما" : "Guide",
            items: pages.map(([name, en, faTitle]) => ({
                text: fa ? faTitle : en,
                link: name === "index" ? `${p}/guide/` : `${p}/guide/${name}`
            }))
        }
    ]
});

const nav = (p: string, fa: boolean) => [
    { text: fa ? "راهنما" : "Guide", link: `${p}/guide/` },
    { text: fa ? "نصب" : "Install", link: `${p}/guide/install` },
    { text: fa ? "سرور" : "Server", link: `${p}/guide/server` }
];

export default defineConfig({
    base,
    title: "Gozargah",
    cleanUrls: true,
    head: [["link", { rel: "icon", href: `${base}favicon.svg`, type: "image/svg+xml" }]],
    locales: {
        root: {
            label: "فارسی",
            lang: "fa",
            dir: "rtl",
            description: "مسیردهی ترافیک برنامه‌ها به پروکسی برای لینوکس، با محافظت در برابر نشت",
            themeConfig: { nav: nav("", true), sidebar: sidebar("", true) }
        },
        en: {
            label: "English",
            lang: "en",
            dir: "ltr",
            link: "/en/",
            description: "Per-application proxy routing for Linux, with leak protection",
            themeConfig: { nav: nav("/en", false), sidebar: sidebar("/en", false) }
        }
    },
    themeConfig: {
        logo: "/favicon.svg",
        search: { provider: "local" },
        socialLinks: [{ icon: "github", link: "https://github.com/mnr73/gozargah" }],
        footer: { message: "MIT License", copyright: "mnrtech" }
    }
});
