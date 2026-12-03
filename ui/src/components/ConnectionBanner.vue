<script setup lang="ts">
import { computed } from "vue";

import Btn from "@/components/Btn.vue";

import { IconError, IconOffline, IconRefresh } from "@/icons";
import { useSessionStore } from "@/stores/session";

const session = useSessionStore();

const view = computed(() => {
    switch (session.connection) {
        case "reconnecting":
            return {
                icon: IconRefresh,
                spin: true,
                text: "Connection lost. Reconnecting…",
                sub: "What you see may be out of date.",
            };
        case "offline":
            return {
                icon: IconOffline,
                spin: false,
                text: "Cannot reach the Gozargah service.",
                sub: "Nothing on this page is current. Traffic is handled by the service on its own.",
            };
        case "auth_expired":
            return {
                icon: IconError,
                spin: false,
                text: "Your session ended.",
                sub: "Sign in again to continue.",
            };
        default:
            return null;
    }
});
</script>

<template>
    <div
        v-if="view"
        role="status"
        class="flex items-center gap-3 border-b border-warn-line bg-warn-bg px-6 py-2 text-xs text-warn"
    >
        <component
            :is="view.icon"
            class="size-4 shrink-0"
            :class="view.spin && 'animate-[gzg-spin_1s_linear_infinite]'"
        />
        <span class="font-semibold">{{ view.text }}</span>
        <span class="text-soft">{{ view.sub }}</span>
        <Btn
            v-if="session.connection === 'auth_expired'"
            tone="primary"
            size="sm"
            class="ms-auto"
            @click="$router.push('/signin')"
        >
            Sign in
        </Btn>
    </div>
</template>
