<script setup lang="ts">
import { computed, ref, watch } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Card from "@/components/Card.vue";
import DnsModePicker from "@/components/DnsModePicker.vue";
import Dot from "@/components/Dot.vue";
import Empty from "@/components/Empty.vue";
import Field from "@/components/Field.vue";
import HelpNote from "@/components/HelpNote.vue";
import PageHeader from "@/components/PageHeader.vue";
import SelectInput from "@/components/SelectInput.vue";
import Switch from "@/components/Switch.vue";
import TextInput from "@/components/TextInput.vue";

import { IconDns } from "@/icons";
import {
    PROVIDERS,
    SCOPE_OPTIONS,
    bootstrapError,
    bootstrapList,
    customUrlError,
    dnsState,
    fallbackChain,
    parseRoute,
    qtypeName,
    rcodeText,
    routeValue,
} from "@/modules/dns";
import { sourceLabel } from "@/modules/dnsservers";
import { clock, exeName } from "@/modules/format";
import { ApiError, api } from "@/modules/transport";
import type { SettingsPatch } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

interface DnsSettings {
    provider: string;
    custom_url?: string | null;
    custom_bootstrap?: string[];
    route: { type: string; proxy_id?: string };
    fallback_plain: boolean;
    fallback_system?: boolean;
    upstreams?: string[];
    enabled: boolean;
    scope?: "all" | "proxied";
}

const live = useLiveStore();
const settings = ref<DnsSettings | null>(null);
const provider = ref("cloudflare");
const customUrl = ref("");
const bootstrap = ref("");
const route = ref("auto");
const fallback = ref(false);
const fallbackSystem = ref(false);
const hasServers = ref(false);
const scope = ref<"all" | "proxied">("all");
const saving = ref(false);
const saved = ref(false);
const error = ref("");
const touched = ref(false);
const lookupName = ref("");
const lookupResult = ref("");
const looking = ref(false);

const recent = computed(() => live.dns.slice(0, 100));
const answerText = (q: { answers: string[]; rcode: number }) =>
    q.answers.length ? q.answers.join(", ") : rcodeText(q.rcode);
const stats = computed(() => live.status?.dns.stats);
// the truth: read back from the firewall, not the switch
const protection = computed(() =>
    live.status
        ? dnsState(live.status.dns, live.status.security.state !== "off")
        : { tone: "off" as const, text: "Reading the state…" },
);
const proxies = computed(() => live.status?.proxies ?? []);
const chain = computed(() =>
    fallbackChain({
        plain: fallback.value,
        system: fallbackSystem.value,
        hasServers: hasServers.value,
    }),
);
const isCustom = computed(() => provider.value === "custom");
const urlError = computed(() => (isCustom.value ? customUrlError(customUrl.value) : ""));
const bsError = computed(() => bootstrapError(bootstrap.value));
const dirty = computed(() => {
    const s = settings.value;
    if (!s) return false;
    return (
        provider.value !== s.provider ||
        route.value !== routeValue(s.route) ||
        fallback.value !== s.fallback_plain ||
        fallbackSystem.value !== (s.fallback_system ?? false) ||
        scope.value !== (s.scope ?? "all") ||
        (isCustom.value &&
            (customUrl.value !== (s.custom_url ?? "") ||
                bootstrap.value !== (s.custom_bootstrap ?? []).join(", ")))
    );
});
const routeOptions = computed(() => [
    { value: "auto", label: "Automatic: the first proxy that is up" },
    { value: "direct", label: "Direct" },
    ...proxies.value.map((p) => ({
        value: `proxy:${p.proxy.id}`,
        label: `Through ${p.proxy.name}`,
    })),
]);

function fill(s: DnsSettings) {
    settings.value = s;
    provider.value = s.provider;
    customUrl.value = s.custom_url ?? "";
    bootstrap.value = (s.custom_bootstrap ?? []).join(", ");
    route.value = routeValue(s.route);
    fallback.value = s.fallback_plain;
    fallbackSystem.value = s.fallback_system ?? false;
    hasServers.value = (s.upstreams ?? []).length > 0;
    scope.value = s.scope ?? "all";
}

async function load() {
    try {
        fill((await api<{ settings: DnsSettings }>("GET", "/dns/settings")).settings);
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not load the DNS settings";
    }
}
void load();
void live.loadDns();
watch(
    () => live.status?.dns.provider,
    (p) => p && !dirty.value && void load(),
);

async function save() {
    touched.value = true;
    if (urlError.value || bsError.value) return;
    saving.value = true;
    error.value = "";
    saved.value = false;
    try {
        const patch: SettingsPatch = {
            dns_provider: provider.value,
            dns_route: parseRoute(route.value),
            dns_fallback_plain: fallback.value,
            dns_fallback_system: fallbackSystem.value,
            dns_scope: scope.value,
        };
        if (isCustom.value) {
            patch.dns_custom_url = customUrl.value.trim();
            patch.dns_bootstrap = bootstrapList(bootstrap.value);
        }
        await api("PATCH", "/settings", patch);
        await Promise.all([load(), live.loadStatus()]);
        saved.value = true;
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not save the DNS settings";
    } finally {
        saving.value = false;
    }
}

async function lookup() {
    const name = lookupName.value.trim();
    if (!name) return;
    looking.value = true;
    lookupResult.value = "";
    try {
        const r = await api<{ answers: string[]; rcode: number }>("POST", "/dns/resolve", { name });
        lookupResult.value = answerText(r);
        await live.loadDns();
    } catch (e) {
        lookupResult.value = e instanceof ApiError ? e.message : "The lookup failed";
    } finally {
        looking.value = false;
    }
}
</script>

<template>
    <PageHeader title="DNS">
        <template #meta>
            <span class="inline-flex items-center gap-1.5 text-xs text-soft">
                <Dot :tone="protection.tone === 'ok' ? 'ok' : 'off'" />
                {{ protection.text }}
            </span>
        </template>
    </PageHeader>

    <div class="px-4 pt-4 md:px-6">
        <HelpNote title="What is DNS, and what does this page do?">
            <p class="m-0">
                Before a program can connect to <code class="font-mono">example.com</code>, it asks
                a DNS server for that name's address. Normally the question travels in plain text,
                so your network (and anyone on it) sees every site you visit, and can answer with a
                wrong address. That is a <strong class="text-ink">DNS leak</strong>, and it happens
                even when your traffic itself goes through a proxy.
            </p>
            <p class="m-0">
                Gozargah fixes this by catching every program's DNS question (even a program that
                asks
                <code class="font-mono">8.8.8.8</code> directly) and answering it itself. It asks
                the provider you choose over <strong class="text-ink">DoH</strong> (DNS over HTTPS):
                the same question, but encrypted and sent through your proxy, so your network sees
                nothing.
            </p>
            <ul class="m-0 flex list-disc flex-col gap-2 ps-5">
                <li>
                    <strong class="text-ink">How DNS is handled</strong> is the main choice.
                    <em>Encrypted</em> is the recommended one. <em>Plain text</em> still lets
                    Gozargah answer (your records and servers from the DNS Servers page apply), but
                    nothing is encrypted. <em>Off</em> lets programs ask their own DNS servers.
                </li>
                <li>
                    <strong class="text-ink">Provider</strong> is who answers: Cloudflare, Google,
                    Quad9 or AdGuard, or your own DoH address. They all see the names you ask for,
                    so pick the one you trust.
                </li>
                <li>
                    <strong class="text-ink">Bootstrap addresses</strong> (custom only). To reach
                    your DoH server, Gozargah first needs its address. These are the addresses to
                    use for that one step.
                </li>
                <li>
                    <strong class="text-ink">Reach the resolver</strong> is the road the encrypted
                    question takes. "Automatic" uses the first proxy that is up. If every proxy is
                    down, the lookup fails; it never goes direct. "Direct" skips the proxy, so your
                    network can see that you use this provider (not the names).
                </li>
                <li>
                    <strong class="text-ink">Unencrypted fallback.</strong> Off (safe): if DoH
                    fails, the lookup fails, and that site does not open. On: the lookup is sent in
                    plain text so it keeps working, which is exactly the leak this page prevents.
                </li>
            </ul>
            <p class="m-0">
                <strong class="text-ink">Look up a name.</strong> It asks Gozargah's resolver, to
                check that a provider or a rule works.
                <strong class="text-ink">Recent queries.</strong> It shows what programs asked, who
                answered (cache, encrypted, or plain text), and how long it took. Plain text here
                means a leak.
            </p>
            <p class="m-0">
                Note: DNS is only redirected while capture is on (the dot next to the title shows
                it). The
                <strong class="text-ink">Security</strong> page has the matching protections:
                blocking DNS-over-TLS and browsers' own DoH.
            </p>
        </HelpNote>
    </div>

    <div
        class="grid gap-4 px-4 md:px-6 py-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))] items-start"
    >
        <Card>
            <div class="grid grid-cols-3 gap-3 text-center">
                <div>
                    <div class="text-xl font-semibold">{{ stats?.total ?? 0 }}</div>
                    <div class="text-[11px] text-muted">queries since start</div>
                </div>
                <div>
                    <div
                        class="text-xl font-semibold"
                        :class="(stats?.encrypted_pct ?? 100) < 100 && 'text-warn'"
                    >
                        {{ stats?.encrypted_pct ?? 0 }}%
                    </div>
                    <div class="text-[11px] text-muted">encrypted</div>
                </div>
                <div>
                    <div class="text-xl font-semibold" :class="stats?.failures ? 'text-block' : ''">
                        {{ stats?.failures ?? 0 }}
                    </div>
                    <div class="text-[11px] text-muted">failures</div>
                </div>
            </div>
            <div class="text-xs text-soft">
                <span v-if="stats?.upstream"
                    >Upstream <span class="font-mono text-ink">{{ stats.upstream }}</span> · </span
                >{{ stats?.cache ?? 0 }} answered from cache, {{ stats?.plain_fallbacks ?? 0 }} sent
                in plain text
            </div>
            <div v-if="stats?.last_error" class="font-mono text-xs break-words text-block">
                {{ stats.last_error }}
            </div>
        </Card>

        <Card>
            <DnsModePicker />
            <div class="border-t border-line" />
            <Field label="Provider" for="dns-provider">
                <SelectInput
                    id="dns-provider"
                    v-model="provider"
                    :options="PROVIDERS.map((p) => ({ value: p.value, label: p.label }))"
                />
            </Field>
            <template v-if="isCustom">
                <Field label="DoH address" for="dns-url" :error="touched ? urlError : undefined">
                    <TextInput
                        id="dns-url"
                        v-model="customUrl"
                        mono
                        placeholder="https://dns.example/dns-query"
                    />
                </Field>
                <Field
                    label="Bootstrap addresses"
                    for="dns-bs"
                    hint="Only used to find the DoH server's own address"
                    :error="touched ? bsError : undefined"
                >
                    <TextInput
                        id="dns-bs"
                        v-model="bootstrap"
                        mono
                        placeholder="1.1.1.1, 9.9.9.9"
                    />
                </Field>
            </template>
            <Field
                label="Encrypt"
                for="dns-scope"
                hint="Programs on the bypass list (the proxy core itself) are never encrypted by Gozargah, in either mode"
            >
                <SelectInput id="dns-scope" v-model="scope" :options="SCOPE_OPTIONS" />
            </Field>
            <p v-if="scope === 'proxied'" class="m-0 text-xs text-warn">
                Only names that a rule sends through a proxy are encrypted. Every other lookup goes
                to your network's own DNS in plain text, so your network can see which sites those
                are. It is also not counted as encrypted in the numbers above.
            </p>
            <Field label="Reach the resolver" for="dns-route">
                <SelectInput id="dns-route" v-model="route" :options="routeOptions" />
            </Field>
            <div class="flex flex-col gap-3 rounded-lg border border-line p-3">
                <div>
                    <div class="text-sm font-semibold">If encrypted DNS fails</div>
                    <div class="text-xs text-soft">
                        Tried in this order. Each step after the first sends the lookup in plain
                        text, so each is its own choice and both start off.
                    </div>
                </div>
                <ol class="m-0 flex list-none flex-col gap-2 p-0">
                    <li class="flex items-start gap-3">
                        <span
                            class="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-raised text-[11px] font-semibold"
                            >1</span
                        >
                        <div class="text-xs">
                            <div class="font-semibold">Encrypted (DoH)</div>
                            <div class="text-soft">The provider chosen above.</div>
                        </div>
                    </li>
                    <li class="flex items-start gap-3">
                        <span
                            class="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-raised text-[11px] font-semibold"
                            >2</span
                        >
                        <div class="flex-1 text-xs">
                            <div class="font-semibold">
                                {{
                                    hasServers ? "Your servers" : "The resolver each program asked"
                                }}
                            </div>
                            <div class="text-soft">
                                {{
                                    hasServers
                                        ? "The plain DNS servers on the DNS Servers page."
                                        : "No server is listed on the DNS Servers page, so the resolver the program itself asked."
                                }}
                            </div>
                        </div>
                        <Switch
                            v-model="fallback"
                            label="Fall back to your servers in plain text"
                        />
                    </li>
                    <li class="flex items-start gap-3">
                        <span
                            class="mt-0.5 grid size-5 shrink-0 place-items-center rounded-full bg-raised text-[11px] font-semibold"
                            >3</span
                        >
                        <div class="flex-1 text-xs">
                            <div class="font-semibold">The system's own DNS</div>
                            <div class="text-soft">
                                The last resort: whatever this computer's network settings say
                                (<code class="font-mono">/etc/resolv.conf</code>).
                            </div>
                        </div>
                        <Switch
                            v-model="fallbackSystem"
                            label="Fall back to the system DNS in plain text"
                        />
                    </li>
                </ol>
                <div
                    class="text-xs"
                    :class="chain.tone === 'warn' ? 'text-warn' : 'text-muted'"
                    role="status"
                >
                    {{ chain.outcome }}
                </div>
            </div>
            <p
                v-if="error"
                role="alert"
                class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
            >
                {{ error }}
            </p>
            <div class="flex items-center gap-3">
                <Btn tone="primary" :loading="saving" :disabled="!dirty" @click="save"
                    >Save and apply</Btn
                >
                <span v-if="saved && !dirty" class="text-xs text-direct" role="status"
                    >Applied</span
                >
                <span v-else-if="dirty" class="text-xs text-muted">Unsaved changes</span>
            </div>
        </Card>

        <Card>
            <div class="font-semibold">Look up a name</div>
            <p class="m-0 text-xs text-soft">
                Asks the resolver Gozargah runs, the same one every app uses. Useful to check a rule
                or a provider.
            </p>
            <form class="flex gap-2" @submit.prevent="lookup">
                <TextInput
                    v-model="lookupName"
                    mono
                    placeholder="example.com"
                    class="flex-1"
                    aria-label="Name to look up"
                />
                <Btn type="submit" :loading="looking" :disabled="!lookupName.trim()">Look up</Btn>
            </form>
            <div v-if="lookupResult" class="font-mono text-xs break-words" role="status">
                {{ lookupResult }}
            </div>
        </Card>
    </div>

    <section class="px-4 md:px-6 pb-6" aria-label="Live queries">
        <div class="mb-2 text-sm font-semibold">Recent queries</div>
        <div class="overflow-x-auto rounded-[10px] border border-line bg-card">
            <div class="min-w-[720px]">
                <div
                    class="grid gap-3 border-b border-line bg-header px-4 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase [grid-template-columns:70px_minmax(110px,0.8fr)_minmax(180px,1.6fr)_56px_minmax(150px,1.4fr)_130px_60px]"
                >
                    <span>Time</span><span>App</span><span>Name</span><span>Type</span
                    ><span>Answer</span><span>Source</span><span class="text-end">ms</span>
                </div>
                <Empty v-if="!recent.length" :icon="IconDns" title="No queries yet"
                    >Lookups appear here as programs resolve names.</Empty
                >
                <div
                    v-for="q in recent"
                    :key="q.seq"
                    class="grid items-center gap-3 border-b border-line-soft px-4 py-1.5 text-xs [grid-template-columns:70px_minmax(110px,0.8fr)_minmax(180px,1.6fr)_56px_minmax(150px,1.4fr)_130px_60px]"
                >
                    <span class="font-mono text-muted">{{ clock(q.at_ms) }}</span>
                    <span class="truncate">{{ q.exe ? exeName(q.exe) : "unknown" }}</span>
                    <span class="truncate font-mono">{{ q.name }}</span>
                    <span class="font-mono text-muted">{{ qtypeName(q.qtype) }}</span>
                    <span class="truncate font-mono text-soft">{{ answerText(q) }}</span>
                    <Badge
                        :tone="sourceLabel(q.source).tone"
                        class="self-center justify-self-start"
                        >{{ sourceLabel(q.source).text }}</Badge
                    >
                    <span class="text-end font-mono text-muted">{{ q.latency_ms }}</span>
                </div>
            </div>
        </div>
    </section>
</template>
