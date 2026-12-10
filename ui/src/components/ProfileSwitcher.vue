<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import { onClickOutside } from "@vueuse/core";

import Dot from "@/components/Dot.vue";

import { IconCheck, IconChevronDown } from "@/icons";
import { proxyName } from "@/modules/names";
import { api } from "@/modules/transport";
import type { ProfileList } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const open = ref(false);
const root = ref<HTMLElement | null>(null);
const list = ref<ProfileList | null>(null);
const busy = ref("");
onClickOutside(root, () => (open.value = false));

const label = (a: { type: string; proxy_id?: string }) =>
    a.type === "proxy"
        ? `via ${proxyName(live.lookup, a.proxy_id ?? "")}`
        : a.type === "direct"
          ? "direct"
          : "block";

const active = computed(() => list.value?.profiles.find((p) => p.id === list.value?.active));

async function load() {
    list.value = await api<ProfileList>("GET", "/profiles");
}
async function toggle() {
    open.value = !open.value;
    if (open.value) await load();
}
async function pick(id: string) {
    busy.value = id;
    try {
        await api("POST", `/profiles/${id}/activate`);
        await Promise.all([load(), live.loadStatus()]);
        open.value = false;
    } finally {
        busy.value = "";
    }
}
onMounted(() => load().catch(() => {}));
</script>

<template>
    <div ref="root" class="relative">
        <button
            type="button"
            aria-label="Switch profile"
            aria-haspopup="menu"
            :aria-expanded="open"
            class="flex h-8 items-center gap-2.5 rounded-[7px] border border-line-strong bg-card px-3 hover:bg-raised"
            @click="toggle"
        >
            <Dot tone="proxy" />
            <span class="font-semibold">{{
                live.status?.profile_name ?? active?.name ?? "-"
            }}</span>
            <span class="text-xs text-soft">{{ active ? label(active.default_action) : "" }}</span>
            <IconChevronDown class="size-3.5 text-muted" />
        </button>
        <div
            v-if="open"
            role="menu"
            class="absolute end-0 top-full z-30 mt-1.5 w-72 rounded-lg border border-line-strong bg-card p-1 shadow-2xl"
        >
            <button
                v-for="p in list?.profiles ?? []"
                :key="p.id"
                type="button"
                role="menuitem"
                :disabled="busy !== ''"
                class="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-start hover:bg-raised"
                @click="pick(p.id)"
            >
                <Dot :tone="p.id === list?.active ? 'ok' : 'off'" />
                <span class="min-w-0 flex-1">
                    <span class="block truncate font-semibold">{{ p.name }}</span>
                    <span class="block text-xs text-muted">
                        {{ p.rules }} rules · unmatched: {{ label(p.default_action) }}
                    </span>
                </span>
                <IconCheck v-if="p.id === list?.active" class="size-4 text-accent" />
            </button>
            <RouterLink
                to="/profiles"
                class="block rounded-md px-2.5 py-2 text-xs text-accent hover:bg-raised hover:no-underline"
                @click="open = false"
            >
                Manage profiles…
            </RouterLink>
        </div>
    </div>
</template>
