<script setup lang="ts">
import { computed, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Card from "@/components/Card.vue";
import Dot from "@/components/Dot.vue";
import Field from "@/components/Field.vue";
import HelpNote from "@/components/HelpNote.vue";
import PageHeader from "@/components/PageHeader.vue";
import SelectInput from "@/components/SelectInput.vue";
import Switch from "@/components/Switch.vue";

import { IconRefresh } from "@/icons";
import { LEAK_TITLE, checks, leakSummary } from "@/modules/dns";
import { ago } from "@/modules/format";
import { ApiError, api } from "@/modules/transport";
import type { SettingsPatch } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const busy = ref("");
const testing = ref(false);
const error = ref("");

const status = computed(() => live.status);
const features = computed(() => status.value?.features);
const rows = computed(() => (features.value ? checks(features.value) : []));
const tests = computed(() => status.value?.leak_tests ?? []);
const sum = computed(() => leakSummary(tests.value));
const verified = computed(() => status.value?.security);
const captureOn = computed(() => status.value?.enabled ?? false);

const verdict = computed(() => {
    const v = verified.value;
    if (!v || v.state === "off")
        return {
            tone: "off" as const,
            title: "Capture is off",
            text: "Nothing is redirected or blocked. Your traffic goes out exactly as it did before Gozargah.",
        };
    if (v.state === "degraded")
        return { tone: "bad" as const, title: "Protection is degraded", text: v.reason };
    return {
        tone: "ok" as const,
        title: "Protection is verified",
        text: "Gozargah read the firewall back and every rule it should hold is there.",
    };
});

async function patch(key: string, body: SettingsPatch) {
    busy.value = key;
    error.value = "";
    try {
        await api("PATCH", "/settings", body);
        await live.loadStatus();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not change the setting";
    } finally {
        busy.value = "";
    }
}

async function runTests() {
    testing.value = true;
    error.value = "";
    try {
        await api("POST", "/dns/leak-test");
        await live.loadStatus();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "The leak tests could not run";
    } finally {
        testing.value = false;
    }
}

async function toggleCapture() {
    busy.value = "capture";
    error.value = "";
    try {
        await api("POST", captureOn.value ? "/capture/disable" : "/capture/enable");
        await live.loadStatus();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not change capture";
    } finally {
        busy.value = "";
    }
}

const outcomeTone = (o: string) => (o === "pass" ? "ok" : o === "fail" ? "bad" : "off");
const outcomeText = (o: string) =>
    o === "pass" ? "Passed" : o === "fail" ? "Leak found" : "Not enough data";
</script>

<template>
    <PageHeader title="Security &amp; Leak Protection">
        <Btn :icon="IconRefresh" :loading="testing" @click="runTests">Run leak tests</Btn>
    </PageHeader>

    <div class="flex flex-col gap-4 px-4 md:px-6 py-4">
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>

        <HelpNote title="What is this page for?">
            <p class="m-0">
                Gozargah sends your programs' traffic through a proxy. This page answers one
                question:
                <strong class="text-ink">is that really happening, with no way around it?</strong>
                It has three parts, from top to bottom.
            </p>
            <ul class="m-0 flex list-disc flex-col gap-2 ps-5">
                <li>
                    <strong class="text-ink">The big card.</strong> It says whether protection is
                    on. "Verified" means Gozargah read the firewall back and found every rule it
                    should hold. It is not just your setting.
                </li>
                <li>
                    <strong class="text-ink">What the firewall holds.</strong> It lists each
                    protection and whether it is really in the firewall. "Caught" counts packets
                    that tried to get around it and were stopped.
                </li>
                <li>
                    <strong class="text-ink">Leak tests.</strong> They try to break the protection
                    and report what happened. A failed test is a real leak.
                </li>
            </ul>
            <p class="m-0">
                <strong class="text-ink">Why these settings exist.</strong> a program can skip your
                proxy by asking DNS itself, by using IPv6, or by using a protocol a proxy cannot
                carry. Each switch below closes one of those doors.
            </p>
            <ul class="m-0 flex list-disc flex-col gap-2 ps-5">
                <li>
                    <strong class="text-ink">Kill switch.</strong> Stops traffic that cannot go
                    through a proxy (ping and other non-TCP/UDP protocols) from leaving your
                    computer directly. If Gozargah itself stops, the rules stay, so your connections
                    are cut instead of leaking. Run the restore script to get the internet back
                    (<code class="font-mono">sudo /usr/lib/gozargah/panic-reset.sh</code>). Turn it
                    on if a leak matters more than convenience.
                </li>
                <li>
                    <strong class="text-ink">IPv6.</strong> Rules are written for IPv4. If IPv6 is
                    let through, a program can reach a site over IPv6 and skip your proxy entirely.
                    Leave it on "Block" unless you know your proxy handles IPv6.
                </li>
                <li>
                    <strong class="text-ink">Block DNS-over-TLS.</strong> A program can encrypt its
                    own DNS on port 853 and skip Gozargah's resolver. This blocks that port.
                </li>
                <li>
                    <strong class="text-ink">Block known DoH servers.</strong> Some browsers send
                    DNS to Cloudflare, Google and others over ordinary HTTPS. This blocks those
                    servers' addresses, so the browser falls back to the system resolver (which
                    Gozargah controls).
                </li>
            </ul>
            <p class="m-0">
                Nothing here is enforced while capture is off. The page says so, and the firewall
                list shows "Capture is off".
            </p>
        </HelpNote>

        <Card
            row
            class="items-start gap-4"
            :tone="verdict.tone === 'bad' ? 'warn' : 'default'"
            :aria-label="verdict.title"
        >
            <Dot :tone="verdict.tone" class="mt-1.5" />
            <div class="flex-1">
                <div class="font-semibold">{{ verdict.title }}</div>
                <div class="text-xs text-soft">{{ verdict.text }}</div>
                <div
                    v-if="verified && verified.state !== 'off'"
                    class="mt-1 text-[11px] text-muted"
                >
                    Checked {{ ago(verified.at_ms, live.now) }}
                </div>
            </div>
            <Btn
                :tone="captureOn ? 'default' : 'primary'"
                :loading="busy === 'capture'"
                @click="toggleCapture"
            >
                {{ captureOn ? "Turn capture off" : "Turn capture on" }}
            </Btn>
        </Card>

        <div
            class="grid items-start gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))]"
        >
            <Card flush class="gap-0">
                <div class="border-b border-line px-4 py-3">
                    <div class="font-semibold">What the firewall holds right now</div>
                    <div class="text-xs text-soft">
                        Read back from the running rules, not from your settings.
                    </div>
                </div>
                <ul class="m-0 list-none p-0">
                    <li
                        v-for="r in rows"
                        :key="r.id"
                        class="flex items-center gap-3 border-b border-line-soft px-4 py-2.5 last:border-b-0"
                    >
                        <Dot :tone="r.active ? 'ok' : 'off'" />
                        <div class="min-w-0 flex-1">
                            <div class="text-sm font-semibold">{{ r.title }}</div>
                            <div class="text-xs text-muted">{{ r.detail }}</div>
                        </div>
                        <span v-if="r.active && r.packets" class="font-mono text-[11px] text-soft"
                            >{{ r.packets }} caught</span
                        >
                        <Badge :tone="r.active ? 'direct' : 'neutral'">{{
                            r.active ? "In the firewall" : captureOn ? "Off" : "Capture is off"
                        }}</Badge>
                    </li>
                </ul>
            </Card>

            <Card class="gap-4">
                <div class="font-semibold">Protections</div>
                <div class="flex items-start gap-3">
                    <Switch
                        :model-value="status?.kill_switch === 'on'"
                        label="Kill switch"
                        :disabled="busy === 'ks'"
                        class="mt-0.5"
                        @update:model-value="patch('ks', { kill_switch: $event ? 'on' : 'off' })"
                    />
                    <div>
                        <div class="text-sm font-semibold">Kill switch</div>
                        <div class="text-xs text-muted">
                            Blocks traffic that cannot go through a proxy (ping and other
                            non-TCP/UDP protocols). If Gozargah stops, the rules stay and your
                            connections are cut instead of leaking.
                        </div>
                    </div>
                </div>
                <Field
                    label="IPv6"
                    for="sec-v6"
                    hint="IPv6 can bypass rules written for IPv4. Blocking it is the safe choice."
                >
                    <SelectInput
                        id="sec-v6"
                        :model-value="status?.ipv6 ?? 'block'"
                        :options="[
                            { value: 'block', label: 'Block IPv6' },
                            { value: 'pass', label: 'Let IPv6 through, unprotected' },
                        ]"
                        @update:model-value="patch('v6', { ipv6: $event as 'block' | 'pass' })"
                    />
                </Field>
                <div class="flex items-start gap-3">
                    <Switch
                        :model-value="features?.dot_block ?? false"
                        label="Block DNS-over-TLS"
                        :disabled="busy === 'dot'"
                        class="mt-0.5"
                        @update:model-value="patch('dot', { dns_block_dot: $event })"
                    />
                    <div>
                        <div class="text-sm font-semibold">Block DNS-over-TLS (port 853)</div>
                        <div class="text-xs text-muted">
                            Stops apps from sending DNS around the resolver.
                        </div>
                    </div>
                </div>
                <div class="flex items-start gap-3">
                    <Switch
                        :model-value="features?.doh_block ?? false"
                        label="Block known DoH servers"
                        :disabled="busy === 'doh'"
                        class="mt-0.5"
                        @update:model-value="patch('doh', { dns_block_known_doh: $event })"
                    />
                    <div>
                        <div class="text-sm font-semibold">Block known DoH servers</div>
                        <div class="text-xs text-muted">
                            Browsers with their own encrypted DNS fall back to the system resolver.
                        </div>
                    </div>
                </div>
                <p
                    v-if="!captureOn"
                    class="m-0 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn"
                >
                    Capture is off, so these settings are saved but nothing is enforced until you
                    turn capture on.
                </p>
            </Card>
        </div>

        <section aria-label="Leak tests">
            <div class="mb-2 flex items-center gap-3">
                <div class="text-sm font-semibold">Leak tests</div>
                <span class="text-xs text-muted"
                    >{{ sum.pass }} passed · {{ sum.fail }} failed · {{ sum.unknown }} not enough
                    data</span
                >
            </div>
            <div class="overflow-hidden rounded-[10px] border border-line bg-card">
                <div
                    v-for="t in tests"
                    :key="t.kind"
                    class="flex items-start gap-3 border-b border-line-soft px-4 py-3 last:border-b-0"
                >
                    <Dot :tone="outcomeTone(t.outcome)" class="mt-1.5" />
                    <div class="min-w-0 flex-1">
                        <div class="text-sm font-semibold">{{ LEAK_TITLE[t.kind] ?? t.kind }}</div>
                        <div class="text-xs break-words text-soft">{{ t.detail }}</div>
                    </div>
                    <Badge
                        :tone="
                            t.outcome === 'pass'
                                ? 'direct'
                                : t.outcome === 'fail'
                                  ? 'block'
                                  : 'neutral'
                        "
                        >{{ outcomeText(t.outcome) }}</Badge
                    >
                    <span class="w-16 text-end text-[11px] text-muted">{{
                        ago(t.at_ms, live.now)
                    }}</span>
                </div>
                <div v-if="!tests.length" class="p-4 text-xs text-muted">No test has run yet.</div>
            </div>
            <p class="mt-2 mb-0 text-xs text-muted">
                "Not enough data" is shown when a test has nothing to judge (for example no UDP
                traffic yet). It is never shown as a pass.
            </p>
        </section>
    </div>
</template>
