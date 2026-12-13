<script setup lang="ts">
import { computed, ref } from "vue";

import Badge from "@/components/Badge.vue";
import CaptureSwitch from "@/components/CaptureSwitch.vue";
import Card from "@/components/Card.vue";
import Dot from "@/components/Dot.vue";
import PageHeader from "@/components/PageHeader.vue";

import { IconContainer, IconPower, IconShieldOk, IconWarning } from "@/icons";
import { captureView, containersView } from "@/modules/capture";
import { dnsBadge } from "@/modules/dns";
import { ago, bytes, clock, plural } from "@/modules/format";
import { bars, counts, failedLeakTests, protection } from "@/modules/summary";
import { ApiError, api } from "@/modules/transport";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const busy = ref("");
const error = ref("");
const s = computed(() => live.status);
const prot = computed(() => (s.value ? protection(s.value) : null));
const c = computed(() => counts(live.conns));
const chart = computed(() => bars(live.throughput));
const totals = computed(() => ({
    up: live.throughput.reduce((a, x) => a + x.up, 0),
    down: live.throughput.reduce((a, x) => a + x.down, 0),
}));
const failed = computed(() => (s.value ? failedLeakTests(s.value) : []));

// the proxy that rules refer to most often is "the default" one on this screen
const mainProxy = computed(() => {
    const list = s.value?.proxies ?? [];
    return list.find((p) => p.health.state === "up") ?? list[0] ?? null;
});

const cap = computed(() => (s.value ? captureView(s.value) : null));
const ctr = computed(() => (s.value ? containersView(s.value) : null));

async function run(key: string, call: () => Promise<unknown>, fail: string) {
    busy.value = key;
    error.value = "";
    try {
        await call();
        await live.loadStatus();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : fail;
    } finally {
        busy.value = "";
    }
}
const setCapture = (on: boolean) =>
    run(
        "capture",
        () => api("POST", on ? "/capture/enable" : "/capture/disable"),
        "Could not change capture",
    );
const setContainers = (on: boolean) =>
    run(
        "containers",
        () => api("PATCH", "/settings", { capture_containers: on }),
        "Could not change container capture",
    );

const dateLine = computed(
    () =>
        new Date(live.now).toLocaleDateString("en", {
            weekday: "long",
            day: "numeric",
            month: "short",
        }) +
        " · " +
        clock(live.now),
);
const toneText = {
    ok: "text-direct",
    warn: "text-warn",
    bad: "text-block",
    off: "text-soft",
} as const;
const segTotal = computed(() => Math.max(1, c.value.proxy + c.value.direct + c.value.block));
const stateTone = { up: "ok", degraded: "warn", down: "bad", unknown: "off" } as const;
</script>

<template>
    <PageHeader title="Dashboard">
        <template #meta>
            <span class="text-xs text-muted">{{ dateLine }}</span>
        </template>
    </PageHeader>

    <div v-if="!s" class="p-6 text-muted">Loading…</div>
    <div v-else class="flex flex-col gap-4 px-4 md:px-6 py-5">
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>
        <div
            class="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr))]"
        >
            <CaptureSwitch
                v-if="cap"
                :model-value="cap.on"
                title="Capture"
                :icon="IconPower"
                :tone="cap.tone"
                :line="cap.line"
                :busy="busy === 'capture'"
                @update:model-value="setCapture"
            />
            <CaptureSwitch
                v-if="ctr"
                :model-value="ctr.on"
                title="Containers"
                :icon="IconContainer"
                :tone="ctr.tone"
                :line="ctr.line"
                :busy="busy === 'containers'"
                @update:model-value="setContainers"
            >
                <template #badge><Badge tone="warn">Experimental</Badge></template>
                <p class="m-0 mt-2 text-xs text-soft">
                    Docker and Podman. Shown as <span class="font-mono">docker-container</span> in
                    Traffic. IPv6 and DNS encryption are not covered. The mode (TCP and UDP, or TCP
                    only) is chosen in Settings.
                </p>
            </CaptureSwitch>
        </div>

        <div class="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(230px,1fr))]">
            <Card class="!gap-2" aria-label="Active profile">
                <div class="text-[11px] font-semibold tracking-wide text-muted uppercase">
                    Active profile
                </div>
                <div class="text-lg font-[650]">{{ s.profile_name }}</div>
                <div class="text-xs text-soft">
                    {{ plural(live.conns.length, "connection") }} seen since start
                </div>
            </Card>

            <Card class="!gap-2" aria-label="Leak protection">
                <div class="text-[11px] font-semibold tracking-wide text-muted uppercase">
                    Leak protection
                </div>
                <div
                    class="flex items-center gap-2 text-lg font-[650]"
                    :class="toneText[prot!.tone]"
                >
                    <component
                        :is="prot!.tone === 'ok' ? IconShieldOk : IconWarning"
                        class="size-5"
                    />
                    {{ prot!.title }}
                </div>
                <div class="flex flex-wrap gap-x-1.5 text-xs text-soft">
                    <template v-if="prot!.items.length">
                        <template v-for="(it, i) in prot!.items" :key="it.label">
                            <span :class="it.on ? '' : 'font-semibold text-warn'">{{
                                it.label
                            }}</span>
                            <span v-if="i < prot!.items.length - 1" class="text-muted">·</span>
                        </template>
                        <template v-if="s.security.state === 'ok'">
                            <span class="text-muted">·</span> verified {{ clock(s.security.at_ms) }}
                        </template>
                    </template>
                    <template v-else>{{ prot!.detail }}</template>
                </div>
            </Card>

            <Card class="!gap-2" aria-label="DNS">
                <div class="text-[11px] font-semibold tracking-wide text-muted uppercase">DNS</div>
                <div class="text-lg font-[650] capitalize">
                    {{ s.dns.provider === "custom" ? "Custom server" : s.dns.provider }}
                    <Badge :tone="dnsBadge(s.dns).tone" class="ms-1 align-middle">{{
                        dnsBadge(s.dns).text
                    }}</Badge>
                </div>
                <div class="text-xs text-soft">
                    {{ plural(s.dns.stats.total, "query", "queries") }} ·
                    {{ s.dns.stats.encrypted_pct }}% encrypted ·
                    {{ plural(s.dns.stats.plain_fallbacks, "fallback") }}
                </div>
            </Card>

            <Card class="!gap-2" aria-label="Default proxy">
                <div class="text-[11px] font-semibold tracking-wide text-muted uppercase">
                    Default proxy
                </div>
                <template v-if="mainProxy">
                    <div class="text-lg font-[650]">
                        {{ mainProxy.proxy.name }}
                        <span class="text-[13px] font-medium text-muted">{{
                            mainProxy.proxy.kind.toUpperCase()
                        }}</span>
                    </div>
                    <div class="flex items-center gap-1.5 text-xs text-soft">
                        <Dot :tone="stateTone[mainProxy.health.state]" />
                        <span class="capitalize">{{
                            mainProxy.health.state === "up" ? "Connected" : mainProxy.health.state
                        }}</span>
                        <template v-if="mainProxy.health.latency_ms != null">
                            · {{ mainProxy.health.latency_ms }} ms</template
                        >
                        <template v-if="mainProxy.health.exit_ip">
                            · exit IP <span class="font-mono">{{ mainProxy.health.exit_ip }}</span>
                        </template>
                    </div>
                </template>
                <template v-else>
                    <div class="text-lg font-[650] text-soft">None</div>
                    <div class="text-xs text-soft">Add a proxy to route traffic through it.</div>
                </template>
            </Card>
        </div>

        <div
            class="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr))]"
        >
            <Card>
                <div class="flex flex-wrap items-baseline gap-4">
                    <h2 class="m-0 text-sm font-[650]">
                        Traffic · last {{ Math.min(live.throughput.length, 30) || 30 }} seconds
                    </h2>
                    <span class="text-xs text-soft">
                        <span class="inline-block size-2 rounded-[2px] bg-accent" /> Download
                        {{ bytes(totals.down) }}
                    </span>
                    <span class="text-xs text-soft">
                        <span class="inline-block size-2 rounded-[2px] bg-violet" /> Upload
                        {{ bytes(totals.up) }}
                    </span>
                </div>
                <div
                    aria-hidden="true"
                    class="flex h-[150px] items-end gap-1 border-b border-line-strong"
                >
                    <div
                        v-for="(b, i) in chart"
                        :key="i"
                        class="flex h-full flex-1 flex-col justify-end gap-0.5"
                    >
                        <div class="rounded-t-[2px] bg-violet" :style="{ height: b.up + '%' }" />
                        <div class="rounded-t-[2px] bg-accent" :style="{ height: b.down + '%' }" />
                    </div>
                </div>
                <div class="flex justify-between text-[11px] text-muted">
                    <span>30 s ago</span><span>15 s</span><span>Now</span>
                </div>
            </Card>

            <Card>
                <h2 class="m-0 text-sm font-[650]">{{ plural(c.active, "active connection") }}</h2>
                <div
                    class="flex h-2.5 gap-0.5 overflow-hidden rounded-[5px] bg-raised"
                    aria-hidden="true"
                >
                    <div class="bg-[#6aa8ff]" :style="{ flex: c.proxy || 0 }" />
                    <div class="bg-[#4cc38a]" :style="{ flex: c.direct || 0 }" />
                    <div class="bg-block-solid" :style="{ flex: c.block || 0 }" />
                    <div v-if="c.active === 0" :style="{ flex: segTotal }" />
                </div>
                <div class="grid grid-cols-2 gap-2.5">
                    <div class="flex flex-col">
                        <span class="text-xl font-[650] text-proxy">{{ c.proxy }}</span><span
                            class="text-xs text-soft"
                            >Through proxies</span
                        >
                    </div>
                    <div class="flex flex-col">
                        <span class="text-xl font-[650] text-direct">{{ c.direct }}</span><span
                            class="text-xs text-soft"
                            >Direct (by rule)</span
                        >
                    </div>
                    <div class="flex flex-col">
                        <span class="text-xl font-[650] text-block">{{ c.block }}</span><span
                            class="text-xs text-soft"
                            >Blocked by rule</span
                        >
                    </div>
                </div>
            </Card>
        </div>

        <div
            class="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr))]"
        >
            <Card v-if="failed.length" tone="warn">
                <h2 class="m-0 text-sm font-[650]">Leak tests need attention</h2>
                <div v-for="t in failed" :key="t.kind" class="rounded-lg bg-raised p-2.5 text-xs">
                    <span class="font-semibold uppercase">{{ t.kind }}</span> · {{ t.detail }}
                </div>
                <RouterLink to="/security" class="text-xs">Open Security</RouterLink>
            </Card>
            <Card class="!gap-1.5">
                <div class="flex items-center">
                    <h2 class="m-0 text-sm font-[650]">Recent events</h2>
                </div>
                <div v-if="!live.events.length" class="py-3 text-xs text-muted">
                    Nothing happened since you opened this page. Changes of proxies, protection and
                    network show up here.
                </div>
                <div
                    v-for="(e, i) in live.events.slice(0, 6)"
                    :key="i"
                    class="flex items-start gap-2.5 border-b border-line-soft py-1.5 last:border-0"
                >
                    <Dot
                        class="mt-1.5"
                        :tone="
                            e.kind === 'bad'
                                ? 'bad'
                                : e.kind === 'warn'
                                  ? 'warn'
                                  : e.kind === 'ok'
                                    ? 'ok'
                                    : 'proxy'
                        "
                    />
                    <div class="min-w-0 flex-1">
                        <div>{{ e.title }}</div>
                        <div v-if="e.detail" class="text-xs text-muted">{{ e.detail }}</div>
                    </div>
                    <span class="text-xs text-muted">{{ ago(e.at, live.now) }}</span>
                </div>
            </Card>
        </div>
    </div>
</template>
