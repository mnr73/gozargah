<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from "vue";

import { useRoute } from "vue-router";

import ConnectionBanner from "@/components/ConnectionBanner.vue";
import Dot from "@/components/Dot.vue";
import LogoMark from "@/components/LogoMark.vue";
import ProfileSwitcher from "@/components/ProfileSwitcher.vue";
import ServiceDown from "@/components/ServiceDown.vue";

import {
    IconClose,
    IconCommand,
    IconDashboard,
    IconDns,
    IconDnsServers,
    IconLogout,
    IconNetwork,
    IconProfiles,
    IconProxies,
    IconRules,
    IconSecurity,
    IconSettings,
    IconTraffic,
} from "@/icons";
import { isTauri } from "@/modules/transport-tauri";
import { useLiveStore } from "@/stores/live";
import { useSessionStore } from "@/stores/session";

const live = useLiveStore();
const route = useRoute();
const menu = ref(false); // only used below the md breakpoint; the sidebar is always visible above it
watch(
    () => route.fullPath,
    () => (menu.value = false),
);
const session = useSessionStore();

// Dashboard lives at "/", which prefix-matches every route: it may only be active on an exact match.
const ACTIVE = "!bg-accent-soft !text-ink font-semibold";

const nav = [
    { to: "/", label: "Dashboard", icon: IconDashboard },
    { to: "/traffic", label: "Traffic Monitor", icon: IconTraffic },
    { to: "/rules", label: "Routing Rules", icon: IconRules },
    { to: "/proxies", label: "Proxies", icon: IconProxies },
    { to: "/dns", label: "DNS", icon: IconDns },
    { to: "/dns-servers", label: "DNS Servers", icon: IconDnsServers },
    { to: "/security", label: "Security", icon: IconSecurity },
    { to: "/network", label: "Network", icon: IconNetwork },
    { to: "/profiles", label: "Profiles", icon: IconProfiles },
];

onMounted(() => live.start());
onUnmounted(() => live.stop());
</script>

<template>
    <div class="flex min-h-screen flex-col md:h-screen md:flex-row md:overflow-hidden">
        <nav
            aria-label="Main"
            class="flex shrink-0 flex-col gap-0.5 border-b border-line bg-sidebar px-2.5 py-2 md:w-[232px] md:items-stretch md:overflow-y-auto md:border-e md:border-b-0 md:py-3.5"
        >
            <div class="flex shrink-0 items-center gap-2.5 px-2 md:pt-1 md:pb-3.5">
                <LogoMark :size="36" />
                <div class="text-[15px] font-bold">Gozargah</div>
                <button
                    type="button"
                    class="ms-auto grid size-11 place-items-center rounded-md text-soft hover:bg-raised md:hidden"
                    :aria-expanded="menu"
                    aria-controls="main-menu"
                    :aria-label="menu ? 'Close menu' : 'Open menu'"
                    @click="menu = !menu"
                >
                    <component :is="menu ? IconClose : IconCommand" class="size-5" />
                </button>
            </div>
            <div
                id="main-menu"
                class="flex-col gap-0.5 md:flex md:flex-1"
                :class="menu ? 'flex' : 'hidden'"
            >
                <RouterLink
                    v-for="n in nav"
                    :key="n.to"
                    :to="n.to"
                    class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-3 whitespace-nowrap text-soft hover:bg-raised hover:no-underline md:py-2"
                    :active-class="n.to === '/' ? '' : ACTIVE"
                    :exact-active-class="ACTIVE"
                >
                    <component :is="n.icon" class="size-4" />
                    {{ n.label }}
                </RouterLink>
                <RouterLink
                    to="/settings"
                    class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-3 whitespace-nowrap text-soft hover:bg-raised hover:no-underline md:mt-auto md:py-2"
                    active-class="!bg-accent-soft !text-ink font-semibold"
                >
                    <IconSettings class="size-4" />
                    Settings
                </RouterLink>
                <button
                    v-if="session.info?.transport !== 'unix'"
                    type="button"
                    class="flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-3 text-start whitespace-nowrap text-soft hover:bg-raised md:py-2"
                    @click="session.logout().then(() => $router.push('/signin'))"
                >
                    <IconLogout class="size-4" />
                    Sign out
                </button>
            </div>
        </nav>

        <main class="flex min-w-0 flex-1 flex-col md:min-h-0">
            <ConnectionBanner />
            <div class="flex flex-wrap items-center gap-3 border-b border-line px-4 md:px-6 py-2">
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
            <div class="min-h-0 flex-1 md:overflow-y-auto" data-scroll-area>
                <ServiceDown v-if="isTauri() && session.connection === 'offline' && !live.status" />
                <RouterView v-else />
            </div>
        </main>
    </div>
</template>
