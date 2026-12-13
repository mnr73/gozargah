<script setup lang="ts">
import { computed, ref } from "vue";

import Btn from "@/components/Btn.vue";

import { DNS_MODES, type DnsMode, dnsModeOf, dnsModePatch, dnsState } from "@/modules/dns";
import { ApiError, api } from "@/modules/transport";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const busy = ref(false);
const error = ref("");
const pendingPlain = ref(false);

const d = computed(() => live.status?.dns);
const current = computed<DnsMode | null>(() => (d.value ? dnsModeOf(d.value) : null));
// what is REALLY happening (read back from the firewall), under the choice
const state = computed(() =>
    d.value ? dnsState(d.value, (live.status?.security.state ?? "off") !== "off") : null,
);

async function save(m: DnsMode) {
    busy.value = true;
    error.value = "";
    try {
        await api("PATCH", "/settings", dnsModePatch(m));
        await live.loadStatus();
        pendingPlain.value = false;
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not change how DNS is handled";
    } finally {
        busy.value = false;
    }
}

function choose(m: DnsMode) {
    if (busy.value || m === current.value) return;
    // plain text is the one choice that exposes the user's lookups: ask first, in words
    if (m === "plain") pendingPlain.value = true;
    else {
        pendingPlain.value = false;
        void save(m);
    }
}
</script>

<template>
    <div class="flex flex-col gap-3">
        <div>
            <div class="font-semibold">How DNS is handled</div>
            <div class="text-xs text-soft">
                Before a program connects to a site it asks a DNS server for the site's address.
                This decides who answers. It works together with capture: lookups are caught only
                while capture is on.
            </div>
        </div>
        <div role="radiogroup" aria-label="How DNS is handled" class="flex flex-col gap-2">
            <button
                v-for="m in DNS_MODES"
                :key="m.value"
                type="button"
                role="radio"
                :aria-checked="current === m.value"
                :disabled="busy || !d"
                class="flex items-start gap-3 rounded-lg border p-3 text-start transition-colors disabled:opacity-60"
                :class="
                    current === m.value
                        ? 'border-accent bg-accent-soft'
                        : 'border-line hover:border-line-strong'
                "
                @click="choose(m.value)"
            >
                <span
                    class="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border"
                    :class="current === m.value ? 'border-accent' : 'border-line-strong'"
                    aria-hidden="true"
                >
                    <span v-if="current === m.value" class="size-2 rounded-full bg-accent" />
                </span>
                <span class="flex flex-col gap-0.5">
                    <span class="text-sm font-semibold">{{ m.title }}</span>
                    <span class="text-xs text-soft">{{ m.detail }}</span>
                </span>
            </button>
        </div>

        <div
            v-if="pendingPlain"
            class="flex flex-col gap-2 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn"
            role="alert"
        >
            <p class="m-0">
                Send lookups in plain text? Anyone on your network can then see which sites you
                visit. Records you wrote still answer locally. You can switch back at any time.
            </p>
            <div class="flex gap-2">
                <Btn size="sm" tone="danger" :loading="busy" @click="save('plain')"
                    >Use plain text</Btn
                >
                <Btn size="sm" tone="ghost" @click="pendingPlain = false">Keep it as it is</Btn>
            </div>
        </div>

        <div
            v-if="state"
            class="text-xs"
            :class="state.tone === 'ok' ? 'text-proxy' : 'text-warn'"
            role="status"
        >
            Now: {{ state.text }}
        </div>
        <p v-if="error" role="alert" class="m-0 text-xs text-block">{{ error }}</p>
    </div>
</template>
