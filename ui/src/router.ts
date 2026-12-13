import { createRouter as createVueRouter, createWebHistory } from "vue-router";

import { useSessionStore } from "@/stores/session";

export function createRouter() {
    const router = createVueRouter({
        history: createWebHistory(),
        routes: [
            {
                path: "/signin",
                name: "signin",
                component: () => import("@/pages/SignInPage.vue"),
                meta: { public: true },
            },
            {
                path: "/",
                component: () => import("@/layouts/AppLayout.vue"),
                children: [
                    {
                        path: "",
                        name: "dashboard",
                        component: () => import("@/pages/DashboardPage.vue"),
                    },
                    {
                        path: "traffic",
                        name: "traffic",
                        component: () => import("@/pages/TrafficPage.vue"),
                    },
                    {
                        path: "rules",
                        name: "rules",
                        component: () => import("@/pages/RulesPage.vue"),
                    },
                    {
                        path: "proxies",
                        name: "proxies",
                        component: () => import("@/pages/ProxiesPage.vue"),
                    },
                    { path: "dns", name: "dns", component: () => import("@/pages/DnsPage.vue") },
                    {
                        path: "dns-servers",
                        name: "dns-servers",
                        component: () => import("@/pages/DnsServersPage.vue"),
                    },
                    {
                        path: "security",
                        name: "security",
                        component: () => import("@/pages/SecurityPage.vue"),
                    },
                    {
                        path: "network",
                        name: "network",
                        component: () => import("@/pages/NetworkPage.vue"),
                    },
                    {
                        path: "profiles",
                        name: "profiles",
                        component: () => import("@/pages/ProfilesPage.vue"),
                    },
                    {
                        path: "settings",
                        name: "settings",
                        component: () => import("@/pages/SettingsPage.vue"),
                    },
                ],
            },
            { path: "/:rest(.*)*", redirect: "/" },
        ],
    });

    // learn once (per load) who we are; decide where to send the visitor
    router.beforeEach(async (to) => {
        const session = useSessionStore();
        if (!session.info) {
            try {
                await session.refresh();
            } catch {
                return true; // service unreachable: show the app shell with its offline banner
            }
        }
        const authed = session.info?.authenticated ?? false;
        if (!to.meta.public && !authed && session.connection !== "offline")
            return { name: "signin" };
        if (to.name === "signin" && authed) return { name: "dashboard" };
        return true;
    });
    return router;
}
