<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Card from "@/components/Card.vue";
import Dot from "@/components/Dot.vue";
import PageHeader from "@/components/PageHeader.vue";

import { ago } from "@/modules/format";
import { ApiError, api } from "@/modules/transport";
import type { Network } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const net = ref<Network | null>(null);
const error = ref("");
const loadedAt = ref(0);
let timer: ReturnType<typeof setInterval> | undefined;

async function load() {
    try {
        net.value = await api<Network>("GET", "/network");
        loadedAt.value = Date.now();
        error.value = "";
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not read the network state";
    }
}
onMounted(() => {
    void load();
    timer = setInterval(load, 5000); // the daemon also reacts to network changes by itself; this only keeps the view fresh
});
onBeforeUnmount(() => clearInterval(timer));

const net4 = (a: { family: string }) => a.family === "ipv4";
const dest = (r: { destination: string; prefix: number }) =>
    r.prefix === 0 ? "default" : `${r.destination}/${r.prefix}`;
</script>

<template>
    <PageHeader title="Network">
        <template #meta>
            <span class="text-xs text-muted"
                >What your system looks like underneath Gozargah<template v-if="loadedAt">
                    · updated {{ ago(loadedAt, live.now) }}</template
                ></span
            >
        </template>
    </PageHeader>

    <div class="flex flex-col gap-4 px-4 md:px-6 py-4">
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>
        <p class="m-0 text-xs text-soft">
            Gozargah does not edit your routes. It marks the connections it handles and sends them
            through its own routing table. This page only shows what the system has.
        </p>

        <div
            v-if="net"
            class="grid items-start gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))]"
        >
            <Card flush class="gap-0">
                <div class="border-b border-line px-4 py-3 font-semibold">
                    How you reach the internet
                </div>
                <div class="flex flex-col gap-1.5 px-4 py-3 text-xs">
                    <template v-if="net.default_route">
                        <div>
                            Default route
                            <span class="font-mono text-ink">{{
                                net.default_route.gateway ?? "on-link"
                            }}</span>
                            via
                            <span class="font-mono text-ink">{{
                                net.default_route.interface
                            }}</span>
                        </div>
                    </template>
                    <div v-else class="text-warn">
                        No default route: this machine has no way out.
                    </div>
                    <div>
                        System DNS
                        <span v-if="net.resolvers.length" class="font-mono text-ink">{{
                            net.resolvers.join(", ")
                        }}</span>
                        <span v-else class="text-muted">none found</span>
                    </div>
                </div>
            </Card>

            <Card flush class="gap-0">
                <div class="border-b border-line px-4 py-3 font-semibold">Interfaces</div>
                <ul class="m-0 list-none p-0">
                    <li
                        v-for="i in net.interfaces"
                        :key="i.name"
                        class="flex items-start gap-3 border-b border-line-soft px-4 py-2.5 last:border-b-0"
                    >
                        <Dot :tone="i.up ? 'ok' : 'off'" class="mt-1.5" />
                        <div class="min-w-0 flex-1">
                            <div class="flex items-center gap-2">
                                <span class="font-mono text-sm font-semibold">{{ i.name }}</span>
                                <Badge>{{ i.kind }}</Badge>
                                <span v-if="i.mtu" class="text-[11px] text-muted"
                                    >MTU {{ i.mtu }}</span
                                >
                            </div>
                            <div
                                v-for="a in i.addresses.filter(net4)"
                                :key="a.ip"
                                class="font-mono text-xs text-soft"
                            >
                                {{ a.ip }}/{{ a.prefix }}
                            </div>
                            <div
                                v-for="a in i.addresses.filter((x) => !net4(x))"
                                :key="a.ip"
                                class="font-mono text-xs text-muted"
                            >
                                {{ a.ip }}/{{ a.prefix }}
                            </div>
                        </div>
                        <span class="text-xs" :class="i.up ? 'text-direct' : 'text-muted'">{{
                            i.up ? "Up" : "Down"
                        }}</span>
                    </li>
                </ul>
            </Card>
        </div>

        <section v-if="net" aria-label="Routing table">
            <div class="mb-2 text-sm font-semibold">Routing table (IPv4)</div>
            <div class="overflow-x-auto rounded-[10px] border border-line bg-card">
                <div class="min-w-[560px]">
                    <div
                        class="grid gap-3 border-b border-line bg-header px-4 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase [grid-template-columns:minmax(150px,1.2fr)_minmax(120px,1fr)_110px_70px]"
                    >
                        <span>Destination</span><span>Gateway</span><span>Interface</span
                        ><span class="text-end">Metric</span>
                    </div>
                    <div
                        v-for="(r, i) in net.routes"
                        :key="i"
                        class="grid gap-3 border-b border-line-soft px-4 py-1.5 font-mono text-xs [grid-template-columns:minmax(150px,1.2fr)_minmax(120px,1fr)_110px_70px] last:border-b-0"
                        :class="r.prefix === 0 ? 'text-ink' : 'text-soft'"
                    >
                        <span>{{ dest(r) }}</span><span>{{ r.gateway ?? "on-link" }}</span
                        ><span>{{ r.interface }}</span
                        ><span class="text-end">{{ r.metric }}</span>
                    </div>
                </div>
            </div>
        </section>
        <div v-else-if="!error" class="text-muted">Loading…</div>
    </div>
</template>
