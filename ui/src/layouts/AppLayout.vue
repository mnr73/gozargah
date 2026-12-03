<script setup lang="ts">
import { onMounted, onUnmounted } from "vue";

import ConnectionBanner from "@/components/ConnectionBanner.vue";
import Dot from "@/components/Dot.vue";
import ProfileSwitcher from "@/components/ProfileSwitcher.vue";

import {
    IconDashboard,
    IconDns,
    IconLogout,
    IconNetwork,
    IconProfiles,
    IconProxies,
    IconRules,
    IconSecurity,
    IconSettings,
    IconTraffic,
} from "@/icons";
import { useLiveStore } from "@/stores/live";
import { useSessionStore } from "@/stores/session";

const live = useLiveStore();
const session = useSessionStore();

// Dashboard lives at "/", which prefix-matches every route: it may only be active on an exact match.
const ACTIVE = "!bg-accent-soft !text-ink font-semibold";

const nav = [
    { to: "/", label: "Dashboard", icon: IconDashboard },
    { to: "/traffic", label: "Traffic Monitor", icon: IconTraffic },
    { to: "/rules", label: "Routing Rules", icon: IconRules },
    { to: "/proxies", label: "Proxies", icon: IconProxies },
    { to: "/dns", label: "DNS", icon: IconDns },
    { to: "/security", label: "Security", icon: IconSecurity },
    { to: "/network", label: "Network", icon: IconNetwork },
    { to: "/profiles", label: "Profiles", icon: IconProfiles },
];

onMounted(() => live.start());
onUnmounted(() => live.stop());
</script>

<template>
    <div class="flex min-h-screen flex-col md:flex-row">
        <nav
            aria-label="Main"
            class="flex shrink-0 flex-row items-center gap-0.5 overflow-x-auto border-b border-line bg-sidebar px-2.5 py-2 md:w-[232px] md:flex-col md:items-stretch md:overflow-visible md:border-e md:border-b-0 md:py-3.5"
        >
            <div class="flex shrink-0 items-center gap-2.5 px-2 md:pt-1 md:pb-3.5">
                <div class="grid size-7 place-items-center rounded-[7px] bg-accent text-accent-ink">
                    <IconSecurity class="size-4" />
                </div>
                <div class="text-[15px] font-bold">Gozargah</div>
            </div>
            <RouterLink
                v-for="n in nav"
                :key="n.to"
                :to="n.to"
                class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-2 whitespace-nowrap text-soft hover:bg-raised hover:no-underline"
                :active-class="n.to === '/' ? '' : ACTIVE"
                :exact-active-class="ACTIVE"
            >
                <component :is="n.icon" class="size-4" />
                {{ n.label }}
            </RouterLink>
            <RouterLink
                to="/settings"
                class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-2 whitespace-nowrap text-soft hover:bg-raised hover:no-underline md:mt-auto"
                active-class="!bg-accent-soft !text-ink font-semibold"
            >
                <IconSettings class="size-4" />
                Settings
            </RouterLink>
            <button
                v-if="session.info?.transport !== 'unix'"
                type="button"
                class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-2 text-start whitespace-nowrap text-soft hover:bg-raised"
                @click="session.logout().then(() => $router.push('/signin'))"
            >
                <IconLogout class="size-4" />
                Sign out
            </button>
        </nav>

        <main class="flex min-w-0 flex-1 flex-col">
            <ConnectionBanner />
            <div class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-2">
                <span class="inline-flex items-center gap-2 text-xs text-soft">
                    <Dot :tone="live.verified ? 'ok' : live.status?.enabled ? 'warn' : 'off'" />
                    <template v-if="!live.status">Reading state…</template>
                    <template v-else-if="live.verified"
                        >Capture on · verified from the firewall</template
                    >
                    <template v-else-if="live.status.security.state === 'degraded'">
                        Capture degraded: {{ live.status.security.reason }}
                    </template>
                    <template v-else>Capture is off. Nothing is routed.</template>
                </span>
                <div class="ms-auto"><ProfileSwitcher /></div>
            </div>
            <RouterView />
        </main>
    </div>
</template>
