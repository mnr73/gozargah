<script setup lang="ts">
import { computed, ref } from "vue";

import { useClipboard } from "@vueuse/core";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Card from "@/components/Card.vue";
import DnsModePicker from "@/components/DnsModePicker.vue";
import Empty from "@/components/Empty.vue";
import Field from "@/components/Field.vue";
import HelpNote from "@/components/HelpNote.vue";
import ImportDns from "@/components/ImportDns.vue";
import PageHeader from "@/components/PageHeader.vue";
import Switch from "@/components/Switch.vue";
import TextInput from "@/components/TextInput.vue";

import {
    IconAdd,
    IconCheck,
    IconCopy,
    IconDelete,
    IconDnsServers,
    IconImport,
    IconWarning,
} from "@/icons";
import { dnsModePatch, rcodeText } from "@/modules/dns";
import {
    type DnsRecord,
    type DnsServerRule,
    dnsMode,
    ipsError,
    nameError,
    serversError,
    sourceLabel,
    splitList,
} from "@/modules/dnsservers";
import { ApiError, api } from "@/modules/transport";
import { useLiveStore } from "@/stores/live";

interface DnsFull {
    encrypt: boolean;
    upstreams: string[];
    records: DnsRecord[];
    server_rules: DnsServerRule[];
}

const live = useLiveStore();
const cfg = ref<DnsFull | null>(null);
const error = ref("");
const busy = ref(false);
const importing = ref(false);
const { copy, copied } = useClipboard({ copiedDuring: 2000 });

const captureOn = computed(() => (live.status?.security.state ?? "off") !== "off");
const mode = computed(() => (live.status ? dnsMode(live.status.dns, captureOn.value) : null));

async function load() {
    try {
        cfg.value = (await api<{ settings: DnsFull }>("GET", "/dns/settings")).settings;
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not load the DNS settings";
    }
}
void load();
void live.loadDns();

/** One change to the saved lists; the daemon checks it again and the page shows what it saved. */
async function patch(body: Record<string, unknown>) {
    busy.value = true;
    error.value = "";
    try {
        await api("PATCH", "/settings", body);
        await Promise.all([load(), live.loadStatus()]);
        return true;
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not save";
        return false;
    } finally {
        busy.value = false;
    }
}

// ---- upstream servers
const newUpstream = ref("");
const upstreamErr = computed(() => serversError(newUpstream.value, true));
async function addUpstream() {
    if (upstreamErr.value) return;
    const all = [...(cfg.value?.upstreams ?? []), ...splitList(newUpstream.value)];
    if (await patch({ dns_upstreams: all })) newUpstream.value = "";
}
const removeUpstream = (u: string) =>
    patch({ dns_upstreams: (cfg.value?.upstreams ?? []).filter((x) => x !== u) });

// ---- records
const recName = ref("");
const recIps = ref("");
const recTouched = ref(false);
const recErr = computed(() => nameError(recName.value) || ipsError(recIps.value));
async function addRecord() {
    recTouched.value = true;
    if (recErr.value) return;
    const key = recName.value;
    const rec = { name: key, ips: splitList(recIps.value), enabled: true };
    const others = (cfg.value?.records ?? []).filter((r) => r.name !== key.trim().toLowerCase());
    if (await patch({ dns_records: [...others, rec] })) {
        recName.value = recIps.value = "";
        recTouched.value = false;
    }
}
const removeRecord = (r: DnsRecord) =>
    patch({ dns_records: (cfg.value?.records ?? []).filter((x) => x.name !== r.name) });
const toggleRecord = (r: DnsRecord, v: boolean) =>
    patch({
        dns_records: (cfg.value?.records ?? []).map((x) =>
            x.name === r.name ? { ...x, enabled: v } : x,
        ),
    });

// ---- server rules
const ruleDomain = ref("");
const ruleServers = ref("");
const ruleTouched = ref(false);
const ruleErr = computed(
    () => nameError(ruleDomain.value) || serversError(ruleServers.value, true),
);
async function addRule() {
    ruleTouched.value = true;
    if (ruleErr.value) return;
    const rule = { domain: ruleDomain.value, servers: splitList(ruleServers.value), enabled: true };
    const key = ruleDomain.value.trim().toLowerCase();
    const others = (cfg.value?.server_rules ?? []).filter((r) => r.domain !== key);
    if (await patch({ dns_server_rules: [...others, rule] })) {
        ruleDomain.value = ruleServers.value = "";
        ruleTouched.value = false;
    }
}
const removeRule = (r: DnsServerRule) =>
    patch({
        dns_server_rules: (cfg.value?.server_rules ?? []).filter((x) => x.domain !== r.domain),
    });
const toggleRule = (r: DnsServerRule, v: boolean) =>
    patch({
        dns_server_rules: (cfg.value?.server_rules ?? []).map((x) =>
            x.domain === r.domain ? { ...x, enabled: v } : x,
        ),
    });

// ---- export and look-up
const exported = ref("");
async function exportText() {
    try {
        exported.value = (await api<{ text: string }>("GET", "/dns/export")).text;
        await copy(exported.value);
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not export";
    }
}

const lookupName = ref("");
const lookupResult = ref("");
const looking = ref(false);
async function lookup() {
    const name = lookupName.value.trim();
    if (!name) return;
    looking.value = true;
    lookupResult.value = "";
    try {
        const r = await api<{ answers: string[]; rcode: number }>("POST", "/dns/resolve", { name });
        lookupResult.value = r.answers.length ? r.answers.join(", ") : rcodeText(r.rcode);
        await live.loadDns();
    } catch (e) {
        lookupResult.value = e instanceof ApiError ? e.message : "The lookup failed";
    } finally {
        looking.value = false;
    }
}
const recent = computed(() =>
    live.dns.filter((q) => q.source === "record" || q.source === "direct").slice(0, 8),
);
const showIps = (r: DnsRecord) => (r.ips.length ? r.ips.join(", ") : "does not exist (blocked)");
</script>

<template>
    <PageHeader title="DNS Servers">
        <template #meta>
            <Badge v-if="mode" :tone="mode.tone === 'ok' ? 'direct' : 'warn'" dot>{{
                mode.title
            }}</Badge>
        </template>
    </PageHeader>

    <div class="px-4 pt-4 md:px-6">
        <HelpNote title="What is this page for?">
            <p class="m-0">
                Gozargah answers every program's DNS question itself. This page decides
                <strong class="text-ink">how</strong> it answers, the way a small DNS server such as
                dnsmasq does. It applies while Gozargah is answering DNS (see "How DNS is handled"
                below). The same order is used for every lookup:
            </p>
            <ol class="m-0 flex list-decimal flex-col gap-2 ps-5">
                <li>
                    <strong class="text-ink">Records.</strong> A name you wrote here gets your
                    answer at once, without asking anyone. It covers every sub-domain. A record with
                    no address makes the name not exist, which blocks it.
                </li>
                <li>
                    <strong class="text-ink">Server rules.</strong> A domain you gave its own
                    servers is asked there, in plain text. Useful for a company network that only
                    its own DNS server knows.
                </li>
                <li>
                    <strong class="text-ink">Everything else</strong> is encrypted (DoH) while
                    encryption is on. When it is off, the servers listed below answer, in plain
                    text.
                </li>
            </ol>
            <p class="m-0">
                A plain-text lookup can be read by your network. Every such lookup is labelled in
                the list at the bottom, and is not counted as encrypted on the DNS page.
            </p>
        </HelpNote>
    </div>

    <div v-if="mode?.inactive" class="px-4 pt-4 md:px-6">
        <div
            class="flex flex-wrap items-start gap-3 rounded-[10px] border border-warn-line bg-warn-bg p-4 text-warn"
            role="alert"
        >
            <IconWarning class="mt-0.5 size-5 shrink-0" />
            <div class="min-w-[220px] flex-1">
                <div class="text-sm font-semibold">{{ mode.title }}</div>
                <p class="m-0 mt-1 text-xs">{{ mode.detail }}</p>
            </div>
            <Btn
                v-if="mode.fix === 'enable_dns'"
                tone="primary"
                :loading="busy"
                @click="patch(dnsModePatch('encrypted'))"
                >Let Gozargah answer DNS</Btn
            >
        </div>
    </div>

    <div
        class="grid gap-4 px-4 py-4 md:px-6 [grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))] items-start"
        :class="mode?.inactive && 'opacity-70'"
    >
        <Card>
            <DnsModePicker />
        </Card>

        <Card>
            <div class="font-semibold">Servers</div>
            <p class="m-0 text-xs text-soft">
                Plain DNS servers (an address, and <code class="font-mono">:port</code> if it is not
                53). They answer while encryption is off, and when the DNS page allows the plain
                fallback. If the first does not answer quickly, the next one is asked too and the
                first good answer wins.
            </p>
            <ul v-if="cfg?.upstreams.length" class="m-0 flex list-none flex-col gap-1.5 p-0">
                <li
                    v-for="u in cfg.upstreams"
                    :key="u"
                    class="flex items-center gap-2 rounded-lg border border-line px-3 py-1.5"
                >
                    <code class="flex-1 font-mono text-xs" dir="ltr">{{ u }}</code>
                    <Btn
                        size="sm"
                        tone="ghost"
                        :icon="IconDelete"
                        :aria-label="`Remove ${u}`"
                        @click="removeUpstream(u)"
                    />
                </li>
            </ul>
            <p v-else class="m-0 text-xs text-muted">
                None. While encryption is off, each program's own resolver is asked.
            </p>
            <form class="flex items-start gap-2" @submit.prevent="addUpstream">
                <Field
                    label="Add servers"
                    for="up-add"
                    :hint="newUpstream && upstreamErr ? undefined : 'Separate several with commas'"
                    :error="newUpstream ? upstreamErr : undefined"
                    class="flex-1"
                >
                    <TextInput
                        id="up-add"
                        v-model="newUpstream"
                        mono
                        placeholder="8.8.8.8, 1.1.1.1"
                    />
                </Field>
                <Btn
                    type="submit"
                    class="mt-[22px]"
                    :icon="IconAdd"
                    :disabled="!!upstreamErr || busy"
                    >Add</Btn
                >
            </form>
        </Card>

        <Card>
            <div class="font-semibold">Records</div>
            <p class="m-0 text-xs text-soft">
                A name Gozargah answers by itself. Leave the address empty to make the name not
                exist.
            </p>
            <Empty v-if="cfg && !cfg.records.length" title="No records" :icon="IconDnsServers">
                Add one below, or import a dnsmasq file.
            </Empty>
            <ul v-else class="m-0 flex list-none flex-col gap-1.5 p-0">
                <li
                    v-for="r in cfg?.records ?? []"
                    :key="r.name"
                    class="flex items-center gap-3 rounded-lg border border-line px-3 py-1.5"
                    :class="!r.enabled && 'opacity-60'"
                >
                    <div class="min-w-0 flex-1" dir="ltr">
                        <div class="truncate font-mono text-xs font-semibold">{{ r.name }}</div>
                        <div
                            class="truncate font-mono text-[11px]"
                            :class="r.ips.length ? 'text-soft' : 'text-block'"
                        >
                            {{ showIps(r) }}
                        </div>
                    </div>
                    <Switch
                        :model-value="r.enabled"
                        :label="`Use the record for ${r.name}`"
                        @update:model-value="toggleRecord(r, $event)"
                    />
                    <Btn
                        size="sm"
                        tone="ghost"
                        :icon="IconDelete"
                        :aria-label="`Remove ${r.name}`"
                        @click="removeRecord(r)"
                    />
                </li>
            </ul>
            <form
                class="grid gap-2 [grid-template-columns:repeat(auto-fit,minmax(150px,1fr))]"
                @submit.prevent="addRecord"
            >
                <Field
                    label="Name"
                    for="rec-name"
                    :error="recTouched ? nameError(recName) : undefined"
                >
                    <TextInput id="rec-name" v-model="recName" mono placeholder="api.example.com" />
                </Field>
                <Field
                    label="Address(es)"
                    for="rec-ips"
                    hint="Empty = blocked"
                    :error="recTouched ? ipsError(recIps) : undefined"
                >
                    <TextInput
                        id="rec-ips"
                        v-model="recIps"
                        mono
                        placeholder="10.0.0.5, 2001:db8::5"
                    />
                </Field>
                <div class="col-span-full">
                    <Btn type="submit" :icon="IconAdd" :disabled="busy">Add record</Btn>
                </div>
            </form>
        </Card>

        <Card>
            <div class="font-semibold">Server rules</div>
            <p class="m-0 text-xs text-soft">
                A domain (and its sub-domains) asked at its own servers. These are plain DNS even
                when encryption is on, and the list below says so.
            </p>
            <Empty
                v-if="cfg && !cfg.server_rules.length"
                title="No server rules"
                :icon="IconDnsServers"
            >
                For example a company domain that only the company's DNS knows.
            </Empty>
            <ul v-else class="m-0 flex list-none flex-col gap-1.5 p-0">
                <li
                    v-for="r in cfg?.server_rules ?? []"
                    :key="r.domain"
                    class="flex items-center gap-3 rounded-lg border border-line px-3 py-1.5"
                    :class="!r.enabled && 'opacity-60'"
                >
                    <div class="min-w-0 flex-1" dir="ltr">
                        <div class="truncate font-mono text-xs font-semibold">{{ r.domain }}</div>
                        <div class="truncate font-mono text-[11px] text-soft">
                            {{ r.servers.join(", ") }}
                        </div>
                    </div>
                    <Switch
                        :model-value="r.enabled"
                        :label="`Use the rule for ${r.domain}`"
                        @update:model-value="toggleRule(r, $event)"
                    />
                    <Btn
                        size="sm"
                        tone="ghost"
                        :icon="IconDelete"
                        :aria-label="`Remove ${r.domain}`"
                        @click="removeRule(r)"
                    />
                </li>
            </ul>
            <form
                class="grid gap-2 [grid-template-columns:repeat(auto-fit,minmax(150px,1fr))]"
                @submit.prevent="addRule"
            >
                <Field
                    label="Domain"
                    for="rule-domain"
                    :error="ruleTouched ? nameError(ruleDomain) : undefined"
                >
                    <TextInput
                        id="rule-domain"
                        v-model="ruleDomain"
                        mono
                        placeholder="corp.example"
                    />
                </Field>
                <Field
                    label="Servers"
                    for="rule-servers"
                    :error="ruleTouched ? serversError(ruleServers, true) : undefined"
                >
                    <TextInput
                        id="rule-servers"
                        v-model="ruleServers"
                        mono
                        placeholder="10.0.0.53"
                    />
                </Field>
                <div class="col-span-full">
                    <Btn type="submit" :icon="IconAdd" :disabled="busy">Add rule</Btn>
                </div>
            </form>
        </Card>

        <Card>
            <div class="font-semibold">dnsmasq file</div>
            <p class="m-0 text-xs text-soft">
                Bring the <code class="font-mono">address=</code> and
                <code class="font-mono">server=</code> lines of an existing dnsmasq file, or copy
                yours out in the same words. Other lines (<code class="font-mono">cache-size</code>,
                <code class="font-mono">dnssec</code>, ...) are not used and are shown to you.
            </p>
            <div class="flex flex-wrap gap-2">
                <Btn :icon="IconImport" @click="importing = true">Import a file</Btn>
                <Btn :icon="copied ? IconCheck : IconCopy" @click="exportText">{{
                    copied ? "Copied" : "Copy as dnsmasq lines"
                }}</Btn>
            </div>
            <pre
                v-if="exported"
                dir="ltr"
                class="m-0 max-h-48 overflow-auto rounded-lg border border-line bg-page p-3 font-mono text-[11px]"
                >{{ exported }}</pre>
        </Card>

        <Card>
            <div class="font-semibold">Look up a name</div>
            <p class="m-0 text-xs text-soft">
                Asks Gozargah's resolver, the same one every program uses. The list below shows who
                answered.
            </p>
            <form class="flex gap-2" @submit.prevent="lookup">
                <TextInput
                    v-model="lookupName"
                    mono
                    placeholder="api.example.com"
                    class="flex-1"
                    aria-label="Name to look up"
                />
                <Btn type="submit" :loading="looking" :disabled="!lookupName.trim()">Look up</Btn>
            </form>
            <div v-if="lookupResult" class="font-mono text-xs break-words" role="status" dir="ltr">
                {{ lookupResult }}
            </div>
            <ul v-if="recent.length" class="m-0 flex list-none flex-col gap-1 p-0">
                <li
                    v-for="q in recent"
                    :key="q.seq"
                    class="flex items-center gap-2 text-xs"
                    dir="ltr"
                >
                    <Badge :tone="sourceLabel(q.source).tone">{{
                        sourceLabel(q.source).text
                    }}</Badge>
                    <span class="min-w-0 flex-1 truncate font-mono">{{ q.name }}</span>
                    <span class="truncate font-mono text-soft">{{
                        q.answers.join(", ") || rcodeText(q.rcode)
                    }}</span>
                </li>
            </ul>
        </Card>
    </div>

    <p
        v-if="error"
        role="alert"
        class="mx-4 mb-4 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block md:mx-6"
    >
        {{ error }}
    </p>

    <ImportDns
        v-model="importing"
        @imported="
            load();
            live.loadStatus();
        "
    />
</template>
