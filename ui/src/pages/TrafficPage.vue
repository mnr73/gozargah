<script setup lang="ts">
import { computed, ref } from "vue";

import { onKeyStroke, useClipboard, useIntervalFn, useLocalStorage } from "@vueuse/core";

import AppIcon from "@/components/AppIcon.vue";
import Btn from "@/components/Btn.vue";
import Dot from "@/components/Dot.vue";
import Drawer from "@/components/Drawer.vue";
import Empty from "@/components/Empty.vue";
import Modal from "@/components/Modal.vue";
import PageHeader from "@/components/PageHeader.vue";
import RouteBadge from "@/components/RouteBadge.vue";
import TextInput from "@/components/TextInput.vue";

import {
    IconCheck,
    IconChevronDown,
    IconChevronRight,
    IconCopy,
    IconDelete,
    IconEye,
    IconEyeOff,
    IconPause,
    IconPlay,
    IconSearch,
    IconTraffic,
    IconWarning,
} from "@/icons";
import { ago, bytes, duration, exeName, plural } from "@/modules/format";
import {
    type HideRule,
    addHide,
    cleanRules,
    describeHide,
    hideOptions,
    isHidden,
    removeHide,
} from "@/modules/hidden";
import { actionText, proxyName, ruleName } from "@/modules/names";
import { counts, routeOf } from "@/modules/summary";
import {
    type MatchPart,
    type RouteFilter,
    broadWarning,
    bypassWarning,
    connectionJson,
    countTrouble,
    decisionReason,
    defaultParts,
    destination,
    filterConnections,
    groupByApp,
    nameNote,
    partOptions,
    ruleSentence,
    shareRows,
    toggleScopePart,
    troubleHint,
    troubleOf,
    troubleText,
    usableParts,
    withBypass,
    withoutBypass,
} from "@/modules/traffic";
import { ApiError, api } from "@/modules/transport";
import type { Action, Connection, ConnectionDetail } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const MAX_ROWS = 300;
const live = useLiveStore();
const search = ref("");
const filter = ref<RouteFilter>("all");
const selectedId = ref<number | null>(null);
const detail = ref<ConnectionDetail | null>(null);
const drawer = ref(false);
const toast = ref<{ text: string; ruleId?: string; undoBypass?: string } | null>(null);
const saving = ref("");
// what the new rule matches: starts as application + destination, and is reset whenever another row is opened
const parts = ref<MatchPart[]>([]);
const error = ref("");
const { copy } = useClipboard();
let searchInput: HTMLInputElement | null = null;

// "Hide" is a view preference (the connections are still captured and ruled), so it is remembered between visits
const hiddenStored = useLocalStorage<HideRule[]>("gzg.traffic.hidden", []);
const hiddenRules = computed(() => cleanRules(hiddenStored.value));
const hiddenDialog = ref(false);
// every connection that is not hidden: the counts, the filters and the list all work on this
const visible = computed(() =>
    hiddenRules.value.length
        ? live.conns.filter((x) => !isHidden(x, hiddenRules.value))
        : live.conns,
);
const hiddenCount = computed(() => live.conns.length - visible.value.length);

function hide(r: HideRule) {
    hiddenStored.value = addHide(hiddenRules.value, r);
    if (selected.value && isHidden(selected.value, [r])) drawer.value = false;
}
function unhide(r: HideRule) {
    hiddenStored.value = removeHide(hiddenRules.value, r);
    if (!hiddenStored.value.length) hiddenDialog.value = false;
}
function unhideAll() {
    hiddenStored.value = [];
    hiddenDialog.value = false;
}
/** How many of the connections now in the table each rule hides (a rule can hide 0 right now). */
const hiddenRows = computed(() =>
    hiddenRules.value.map((r) => ({
        rule: r,
        ...describeHide(r),
        count: live.conns.filter((x) => isHidden(x, [r])).length,
    })),
);

const c = computed(() => counts(live.conns));

// bytes of still-open connections arrive only when they close: ask for them while this page is on screen
useIntervalFn(() => void live.refreshOpen().catch(() => {}), 2000);
// every connection that passes the filter and the search; the 300-row cap is applied only to what is DRAWN, so group
// totals count all of them
const matching = computed(() =>
    filterConnections(visible.value, filter.value, search.value, live.now),
);
const rows = computed(() => matching.value.slice(0, MAX_ROWS));
const total = computed(() => visible.value.length);

// "Group by application" is a view preference, so it is remembered between visits
const grouped = useLocalStorage("gzg.traffic.grouped", false);
const collapsed = ref<Set<string>>(new Set());
// one section per program when grouped, otherwise a single header-less section with every row
const sections = computed(() => {
    if (!grouped.value) return [{ group: null, conns: rows.value }];
    // the groups are built from ALL matching connections (so their counts and byte totals are right); the rows drawn
    // under them share one budget of MAX_ROWS, and every open group gets some of it
    const groups = groupByApp(matching.value);
    const take = shareRows(
        groups.map((g) => g.conns.length),
        groups.map((g) => collapsed.value.has(g.key)),
        MAX_ROWS,
    );
    return groups.map((g, i) => ({ group: g, conns: g.conns.slice(0, take[i]) }));
});

// how many rows are drawn (the footer says so)
const shown = computed(() => sections.value.reduce((n, x) => n + x.conns.length, 0));

function toggleGroup(key: string) {
    const next = new Set(collapsed.value);
    if (!next.delete(key)) next.add(key);
    collapsed.value = next;
}

const filters = computed<{ id: RouteFilter; label: string; count: number; dot: string }[]>(() => [
    { id: "all", label: "All", count: total.value, dot: "bg-muted" },
    {
        id: "proxy",
        label: "Via proxy",
        count: visible.value.filter((x) => routeOf(x) === "proxy").length,
        dot: "bg-proxy",
    },
    {
        id: "direct",
        label: "Direct",
        count: visible.value.filter((x) => routeOf(x) === "direct").length,
        dot: "bg-direct",
    },
    {
        id: "block",
        label: "Blocked",
        count: visible.value.filter((x) => routeOf(x) === "block").length,
        dot: "bg-block-solid",
    },
    {
        id: "trouble",
        label: "Not working",
        count: countTrouble(visible.value, live.now),
        dot: "bg-warn-solid",
    },
]);

onKeyStroke("/", (e) => {
    const t = e.target as HTMLElement;
    if (t.tagName === "INPUT" || t.tagName === "TEXTAREA") return;
    e.preventDefault();
    searchInput?.focus();
});

function bindSearch(el: unknown) {
    const root = (el as { $el?: HTMLElement } | null)?.$el;
    searchInput = root?.querySelector("input") ?? null;
}

async function open(conn: Connection) {
    selectedId.value = conn.id;
    bypassConfirm.value = false;
    readBypass()
        .then((l) => (onBypass.value = l))
        .catch(() => {});
    parts.value = defaultParts(conn);
    drawer.value = true;
    detail.value = null;
    error.value = "";
    try {
        detail.value = await api<ConnectionDetail>("GET", `/connections/${conn.id}`);
    } catch (e) {
        error.value =
            e instanceof ApiError && e.status === 404
                ? "This connection is too old to be in the table any more."
                : "Could not load the details.";
    }
}

const selected = computed(
    () => live.conns.find((x) => x.id === selectedId.value) ?? detail.value?.connection ?? null,
);

async function makeRule(action: Action, label: string) {
    if (!selected.value || !chosenParts.value.length) return;
    saving.value = label;
    error.value = "";
    try {
        const r = await api<{ id: string }>("POST", `/rules/from-connection/${selected.value.id}`, {
            action,
            match_on: chosenParts.value,
        });
        toast.value = {
            text: `Rule created (${label}): ${sentence.value}`,
            ruleId: r.id,
        };
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not create the rule";
    } finally {
        saving.value = "";
    }
}

const clearing = ref(false);
async function clearAll() {
    clearing.value = true;
    try {
        await api("DELETE", "/connections");
        // every window gets the same event from the daemon; this one does not wait for it
        live.dropFinished();
        if (selected.value && selected.value.ended_ms != null) drawer.value = false;
    } finally {
        clearing.value = false;
    }
}

// "Never capture this program": the bypass list is read fresh each time, because another window may have changed it
const bypassConfirm = ref(false);
const bypassSaving = ref(false);
async function readBypass(): Promise<string[]> {
    const s = await api<{ bypass_exes: string[] }>("GET", "/settings");
    return s.bypass_exes;
}
const onBypass = ref<string[]>([]);
async function addBypass() {
    const exe = selected.value?.exe;
    if (!exe) return;
    bypassSaving.value = true;
    error.value = "";
    try {
        await api("PUT", "/bypass", { exes: withBypass(await readBypass(), exe) });
        onBypass.value = await readBypass();
        bypassConfirm.value = false;
        toast.value = {
            text: `${exeName(exe)} is on the bypass list: it is never captured`,
            undoBypass: exe,
        };
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not change the bypass list";
    } finally {
        bypassSaving.value = false;
    }
}

async function undo() {
    const id = toast.value?.ruleId;
    const exe = toast.value?.undoBypass;
    toast.value = null;
    if (exe) {
        await api("PUT", "/bypass", { exes: withoutBypass(await readBypass(), exe) }).catch(
            () => {},
        );
        onBypass.value = await readBypass().catch(() => onBypass.value);
    }
    if (id) await api("DELETE", `/rules/${id}`).catch(() => {});
}

const traceText: Record<string, (t: Record<string, unknown>) => string> = {
    bypass: (t) => `Process is on the bypass list (${t.glob}): direct, rules not consulted`,
    lan_bypass: (t) => `Destination is in the LAN range ${t.cidr}: direct`,
    rule_matched: (t) => `${ruleName(live.lookup, String(t.rule_id))} matched`,
    rule_skipped: (t) => `${ruleName(live.lookup, String(t.rule_id))} skipped: ${t.why}`,
    default_action: () => "No rule matched: the profile's default action applied",
    proxy_down: (t) =>
        `${proxyName(live.lookup, String(t.proxy_id))} is down: BLOCKED instead of going direct`,
};
const steps = computed(() =>
    (selected.value?.trace ?? []).map((t) => {
        const step = t as unknown as Record<string, unknown>;
        return traceText[String(step.step)]?.(step) ?? String(step.step);
    }),
);
const options = computed(() => (selected.value ? partOptions(selected.value) : []));
const chosenParts = computed(() =>
    selected.value ? usableParts(selected.value, parts.value) : [],
);
const sentence = computed(() => (selected.value ? ruleSentence(selected.value, parts.value) : ""));
const warning = computed(() => (selected.value ? broadWarning(selected.value, parts.value) : ""));

function togglePart(id: MatchPart) {
    parts.value = toggleScopePart(parts.value, id);
}

const matchedRule = computed(() => selected.value?.rule_id ?? null);
const whyChain = computed(() => {
    const s = selected.value;
    if (!s) return [];
    return [
        { text: exeName(s.exe), mono: true },
        {
            text: matchedRule.value ? ruleName(live.lookup, matchedRule.value) : "default action",
        },
        { route: s.action },
        { text: destination(s) },
    ];
});
</script>

<template>
    <PageHeader title="Traffic Monitor">
        <template #meta>
            <span class="inline-flex items-center gap-1.5 text-xs text-soft">
                <Dot :tone="live.paused ? 'warn' : 'ok'" :pulse="!live.paused" />
                {{ live.paused ? "Paused" : "Live" }} · {{ plural(c.active, "active connection") }}
            </span>
        </template>
        <TextInput
            :ref="bindSearch"
            v-model="search"
            :icon="IconSearch"
            placeholder="Search app, domain, IP, port…"
            class="w-full md:w-[280px]"
        >
            <template #end>
                <span
                    class="rounded border border-[#3a4046] px-1.5 font-mono text-[11px] text-muted"
                    >/</span
                >
            </template>
        </TextInput>
    </PageHeader>

    <div class="flex flex-wrap items-center gap-1.5 border-b border-line px-4 md:px-6 py-2.5">
        <button
            v-for="f in filters"
            :key="f.id"
            type="button"
            :aria-pressed="filter === f.id"
            class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium"
            :class="
                filter === f.id
                    ? 'border-accent bg-accent-soft text-ink'
                    : 'border-line-strong bg-card text-soft hover:bg-raised'
            "
            @click="filter = f.id"
        >
            <span class="size-[7px] rounded-full" :class="f.dot" />{{ f.label }}
            <span class="opacity-75">{{ f.count }}</span>
        </button>
        <button
            v-if="hiddenRules.length"
            type="button"
            class="inline-flex h-7 items-center gap-1.5 rounded-md border border-dashed border-line-strong bg-card px-2.5 text-xs font-medium text-soft hover:bg-raised"
            :title="`${plural(hiddenRules.length, 'hide rule')} · click to see them or show them again`"
            @click="hiddenDialog = true"
        >
            <IconEyeOff class="size-3.5" />Hidden
            <span class="opacity-75">{{ hiddenCount }}</span>
        </button>
        <div class="ms-auto flex items-center gap-2">
            <button
                type="button"
                :aria-pressed="grouped"
                class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium"
                :class="
                    grouped
                        ? 'border-accent bg-accent-soft text-ink'
                        : 'border-line-strong bg-card text-soft hover:bg-raised'
                "
                @click="grouped = !grouped"
            >
                <IconCheck v-if="grouped" class="size-3.5 text-accent" />
                Group by application
            </button>
            <Btn
                :icon="IconDelete"
                size="sm"
                :loading="clearing"
                :disabled="!total"
                title="Remove finished connections from the list (open ones stay)"
                @click="clearAll"
            >
                Clear
            </Btn>
            <Btn
                :icon="live.paused ? IconPlay : IconPause"
                size="sm"
                :aria-label="live.paused ? 'Resume live updates' : 'Pause live updates'"
                @click="live.paused = !live.paused"
            >
                {{ live.paused ? "Resume" : "Pause" }}
            </Btn>
        </div>
    </div>

    <section aria-label="Connections" class="min-w-0 flex-1 md:overflow-x-auto">
        <div class="md:min-w-[820px]">
            <div
                class="hidden gap-3 border-b border-line bg-header px-4 md:px-6 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase md:grid [grid-template-columns:minmax(170px,1.1fr)_minmax(220px,1.7fr)_92px_118px_92px_178px]"
            >
                <span>Application</span><span>Destination</span><span>Port</span><span>↑ / ↓</span
                ><span>Duration</span><span>Route</span>
            </div>
            <Empty
                v-if="!matching.length"
                :icon="IconTraffic"
                :title="
                    total
                        ? 'Nothing matches this filter'
                        : hiddenCount
                          ? 'Every connection is hidden'
                          : 'No connections yet'
                "
            >
                {{
                    total
                        ? "Clear the search or pick another filter."
                        : hiddenCount
                          ? "Open the Hidden badge above to show some of them again."
                          : "Connections appear here as programs use the network while capture is on."
                }}
            </Empty>
            <template v-for="sec in sections" :key="sec.group?.key ?? 'all'">
                <button
                    v-if="sec.group"
                    type="button"
                    :aria-expanded="!collapsed.has(sec.group.key)"
                    :aria-label="`${sec.group.name}: ${plural(sec.group.conns.length, 'connection')}`"
                    class="flex w-full cursor-pointer items-center gap-2.5 border-0 border-b border-line bg-header px-4 py-2 text-start md:px-6"
                    @click="toggleGroup(sec.group.key)"
                >
                    <component
                        :is="collapsed.has(sec.group.key) ? IconChevronRight : IconChevronDown"
                        class="size-5 shrink-0 text-soft"
                    />
                    <AppIcon :name="sec.group.name" />
                    <span
                        class="min-w-0 flex-1 truncate font-semibold"
                        :class="collapsed.has(sec.group.key) && 'text-soft'"
                        >{{ sec.group.name }}</span
                    >
                    <span class="hidden items-center gap-3 text-xs text-soft sm:flex">
                        <span>{{ plural(sec.group.conns.length, "connection") }}</span>
                        <span v-if="sec.group.open">{{ sec.group.open }} open</span>
                        <span class="font-mono"
                            >{{ bytes(sec.group.up) }} / {{ bytes(sec.group.down) }}</span
                        >
                    </span>
                    <span class="flex items-center gap-1">
                        <span
                            v-if="sec.group.routes.proxy"
                            class="rounded bg-proxy-bg px-1.5 text-[11px] font-semibold text-proxy"
                            title="Via proxy"
                            >{{ sec.group.routes.proxy }}</span
                        >
                        <span
                            v-if="sec.group.routes.direct"
                            class="rounded bg-direct-bg px-1.5 text-[11px] font-semibold text-direct"
                            title="Direct"
                            >{{ sec.group.routes.direct }}</span
                        >
                        <span
                            v-if="sec.group.routes.block"
                            class="rounded bg-[rgba(255,107,107,0.12)] px-1.5 text-[11px] font-semibold text-block"
                            title="Blocked"
                            >{{ sec.group.routes.block }}</span
                        >
                    </span>
                </button>
                <button
                    v-for="r in sec.conns"
                    :key="r.id"
                    type="button"
                    :aria-pressed="selectedId === r.id"
                    class="grid w-full max-md:grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 border-0 border-b border-line-soft px-4 py-3 text-start md:gap-3 md:px-6 md:py-2 md:[grid-template-columns:minmax(170px,1.1fr)_minmax(220px,1.7fr)_92px_118px_92px_178px] hover:bg-card"
                    :class="[
                        selectedId === r.id && drawer ? 'bg-accent-soft' : '',
                        troubleOf(r, live.now)
                            ? [
                                  'shadow-[inset_3px_0_0_var(--c-warn-solid)]',
                                  !(selectedId === r.id && drawer) && 'bg-warn-bg',
                              ]
                            : '',
                    ]"
                    @click="open(r)"
                >
                    <span class="order-1 flex min-w-0 items-center gap-2.5 md:order-none">
                        <template v-if="sec.group">
                            <span class="ps-9 font-mono text-[11px] text-muted">{{
                                r.pid ? `PID ${r.pid}` : "process unknown"
                            }}</span>
                        </template>
                        <template v-else>
                            <AppIcon :name="exeName(r.exe)" />
                            <span class="flex min-w-0 flex-col">
                                <span class="truncate font-semibold">{{ exeName(r.exe) }}</span>
                                <span class="font-mono text-[11px] text-muted">{{
                                    r.pid ? `PID ${r.pid}` : "process unknown"
                                }}</span>
                            </span>
                        </template>
                    </span>
                    <span class="order-3 flex min-w-0 flex-col md:order-none">
                        <span class="truncate">{{ destination(r) }}</span>
                        <span v-if="r.dst_domain" class="font-mono text-[11px] text-muted">{{
                            r.dst_ip
                        }}</span>
                    </span>
                    <span
                        class="order-4 justify-self-end font-mono text-xs md:order-none md:justify-self-auto"
                        >{{ r.dst_port
                        }}<span class="ms-1 text-muted">{{ r.proto.toUpperCase() }}</span></span
                    >
                    <span class="order-5 hidden font-mono text-xs text-soft md:order-none md:block"
                        >{{ bytes(r.bytes_up) }} / {{ bytes(r.bytes_down) }}</span
                    >
                    <span class="order-6 hidden text-xs text-soft md:order-none md:block">{{
                        duration((r.ended_ms ?? live.now) - r.started_ms)
                    }}</span>
                    <span
                        class="order-2 flex min-w-0 flex-col items-end gap-0.5 md:order-none md:items-stretch"
                    >
                        <RouteBadge
                            :action="r.action"
                            :label="actionText(live.lookup, r.action)"
                            class="self-end md:self-start"
                        />
                        <span
                            v-if="troubleOf(r, live.now)"
                            class="truncate text-[11px] font-semibold text-warn"
                            :title="r.error ?? undefined"
                        >
                            {{ troubleText(r, live.now) }}
                        </span>
                        <span
                            v-else
                            class="truncate text-[11px]"
                            :class="r.error ? 'text-block' : 'text-muted'"
                        >
                            {{
                                r.error ??
                                (r.rule_id ? ruleName(live.lookup, r.rule_id) : "Default action")
                            }}
                        </span>
                    </span>
                </button>
            </template>
            <div v-if="matching.length" class="px-4 md:px-6 py-3 text-xs text-muted">
                Showing {{ shown }} of {{ matching.length
                }}{{ matching.length < total ? ` matching (${total} in all)` : ""
                }}{{ hiddenCount ? ` · ${hiddenCount} hidden` : "" }} · click a connection to
                inspect it or create a rule
            </div>
        </div>
    </section>

    <Drawer
        v-model="drawer"
        :title="selected ? exeName(selected.exe) : 'Connection'"
        :subtitle="selected ? `${destination(selected)} · port ${selected.dst_port}` : undefined"
    >
        <div
            v-if="error"
            role="alert"
            class="mb-4 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </div>
        <template v-if="selected">
            <div class="flex flex-col gap-5">
                <!-- 1. what happened, said once -->
                <div
                    class="flex flex-col gap-1 rounded-lg border p-3"
                    :class="{
                        'border-proxy-line bg-proxy-bg': routeOf(selected) === 'proxy',
                        'border-direct-line bg-direct-bg': routeOf(selected) === 'direct',
                        'border-[#6b2d2d] bg-[rgba(255,107,107,0.1)]':
                            routeOf(selected) === 'block',
                    }"
                >
                    <div class="flex flex-wrap items-center gap-x-2 font-[650]">
                        {{
                            routeOf(selected) === "proxy"
                                ? `Sent through ${proxyName(live.lookup, selected.proxy_id ?? "")}`
                                : routeOf(selected) === "direct"
                                  ? "Sent directly, without a proxy"
                                  : "Blocked"
                        }}
                        <span class="text-xs font-normal text-soft">
                            ·
                            {{
                                selected.ended_ms
                                    ? `ended ${ago(selected.ended_ms, live.now)}`
                                    : "still open"
                            }}
                        </span>
                    </div>
                    <div class="text-xs text-soft">
                        {{ selected.error ?? decisionReason(selected) }}
                    </div>
                </div>

                <div
                    v-if="troubleOf(selected, live.now)"
                    role="status"
                    class="flex items-start gap-2 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-soft"
                >
                    <IconWarning class="mt-px size-4 shrink-0 text-warn" />
                    <span
                        ><b class="text-warn">{{ troubleText(selected, live.now) }}.</b>
                        {{ troubleHint(selected, live.now) }}</span
                    >
                </div>

                <!-- 2. the thing a newcomer came here to do -->
                <section class="flex flex-col gap-3" aria-labelledby="gzg-rule-title">
                    <div>
                        <h3 id="gzg-rule-title" class="m-0 text-sm font-[650]">
                            Change what happens to this traffic
                        </h3>
                        <p class="m-0 mt-0.5 text-xs text-soft">
                            Make a rule so the same thing is decided for you next time. It applies
                            to new connections, not to this one.
                        </p>
                    </div>

                    <p
                        v-if="selected.exe && onBypass.includes(selected.exe)"
                        role="status"
                        class="m-0 rounded-lg border border-warn-line bg-warn-bg p-2.5 text-xs text-warn"
                    >
                        {{ exeName(selected.exe) }} is on the bypass list, so a rule made here will
                        have no effect.
                    </p>
                    <p
                        v-if="nameNote(selected)"
                        class="m-0 rounded-lg border border-warn-line bg-warn-bg p-2.5 text-xs text-warn"
                    >
                        {{ nameNote(selected) }}
                    </p>

                    <div class="flex flex-col gap-2">
                        <p id="gzg-match-label" class="m-0 text-xs text-soft">
                            The rule applies to connections that match everything you tick:
                        </p>
                        <div
                            class="flex flex-wrap gap-2"
                            role="group"
                            aria-labelledby="gzg-match-label"
                        >
                            <button
                                v-for="o in options"
                                :key="o.id"
                                type="button"
                                role="checkbox"
                                :aria-checked="chosenParts.includes(o.id)"
                                :disabled="!!o.unavailable"
                                :title="o.unavailable"
                                class="flex min-h-11 max-w-full cursor-pointer items-center gap-2 rounded-lg border px-3 py-1.5 text-start text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-45"
                                :class="
                                    chosenParts.includes(o.id)
                                        ? 'border-accent bg-accent-soft text-ink'
                                        : 'border-line-strong bg-raised text-soft hover:border-accent'
                                "
                                @click="togglePart(o.id)"
                            >
                                <span
                                    class="grid size-4 shrink-0 place-items-center rounded border"
                                    :class="
                                        chosenParts.includes(o.id)
                                            ? 'border-accent bg-accent text-accent-ink'
                                            : 'border-muted bg-page'
                                    "
                                    aria-hidden="true"
                                >
                                    <IconCheck v-if="chosenParts.includes(o.id)" class="size-3" />
                                </span>
                                <span class="flex min-w-0 flex-col">
                                    <span class="font-semibold">{{ o.label }}</span>
                                    <span class="truncate font-mono text-[11px] text-soft">
                                        {{ o.unavailable ? "not available" : o.value }}
                                    </span>
                                </span>
                            </button>
                        </div>

                        <p
                            class="m-0 rounded-lg bg-raised px-3 py-2 text-xs text-ink"
                            aria-live="polite"
                        >
                            <span class="text-soft">The rule covers:</span> {{ sentence }}
                        </p>
                        <p v-if="warning" role="alert" class="m-0 text-xs text-warn">
                            {{ warning }}
                        </p>
                    </div>

                    <p class="m-0 text-xs text-soft">
                        Next, use the buttons at the bottom: <b class="text-ink">Send via</b> uses
                        one of your proxies, <b class="text-ink">Allow direct</b> skips the proxy,
                        <b class="text-ink">Block</b> cuts it off. The rule is saved at once and
                        Undo appears right after.
                    </p>
                </section>

                <!-- 3. everything technical, folded -->
                <details class="group rounded-lg border border-line">
                    <summary
                        class="flex min-h-11 cursor-pointer list-none items-center gap-2 px-3 text-[13px] font-semibold [&::-webkit-details-marker]:hidden"
                    >
                        <IconChevronRight
                            class="size-4 text-soft transition-transform group-open:rotate-90"
                        />
                        Details and why it was decided this way
                    </summary>
                    <div class="flex flex-col gap-4 border-t border-line p-3">
                        <div class="flex flex-col gap-2">
                            <div class="flex flex-wrap items-center gap-1.5 text-xs">
                                <template v-for="(p, i) in whyChain" :key="i">
                                    <span v-if="i" class="text-muted" aria-hidden="true">→</span>
                                    <RouteBadge
                                        v-if="p.route"
                                        :action="p.route"
                                        :label="actionText(live.lookup, p.route)"
                                    />
                                    <span
                                        v-else
                                        class="rounded-[5px] border border-line-strong bg-raised px-2 py-0.5"
                                        :class="p.mono && 'font-mono'"
                                        >{{ p.text }}</span
                                    >
                                </template>
                            </div>
                            <ol class="m-0 list-decimal ps-5 text-xs text-soft">
                                <li v-for="(t, i) in steps" :key="i">{{ t }}</li>
                            </ol>
                            <div v-if="live.verified" class="text-xs text-direct">
                                The firewall rules for this are in place.
                            </div>
                        </div>
                        <dl class="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                            <dt class="text-muted">Program</dt>
                            <dd class="m-0 font-mono break-all">
                                {{ selected.exe ?? "not known" }}
                                <template v-if="selected.pid"> (PID {{ selected.pid }})</template>
                            </dd>
                            <dt class="text-muted">From</dt>
                            <dd class="m-0 font-mono">{{ selected.src }}</dd>
                            <dt class="text-muted">To</dt>
                            <dd class="m-0 font-mono">
                                {{ selected.dst_ip }}:{{ selected.dst_port }}
                                {{ selected.proto.toUpperCase() }}
                            </dd>
                            <dt class="text-muted">Sent / received</dt>
                            <dd class="m-0 font-mono">
                                {{ bytes(selected.bytes_up) }} / {{ bytes(selected.bytes_down) }}
                            </dd>
                        </dl>
                        <div class="flex flex-wrap gap-2">
                            <Btn size="sm" :icon="IconCopy" @click="copy(selected.dst_ip)"
                                >Copy IP</Btn
                            >
                            <Btn
                                v-if="selected.dst_domain"
                                size="sm"
                                :icon="IconCopy"
                                @click="copy(selected.dst_domain)"
                                >Copy domain</Btn
                            >
                            <Btn size="sm" :icon="IconCopy" @click="copy(connectionJson(selected))"
                                >Copy as JSON</Btn
                            >
                        </div>
                    </div>
                </details>

                <!-- 4. rarely needed -->
                <details class="group rounded-lg border border-line">
                    <summary
                        class="flex min-h-11 cursor-pointer list-none items-center gap-2 px-3 text-[13px] font-semibold [&::-webkit-details-marker]:hidden"
                    >
                        <IconChevronRight
                            class="size-4 text-soft transition-transform group-open:rotate-90"
                        />
                        More options
                    </summary>
                    <div class="flex flex-col gap-4 border-t border-line p-3">
                        <div class="flex flex-col gap-2">
                            <div class="text-xs font-semibold text-ink">Hide from this list</div>
                            <p class="m-0 text-xs text-soft">
                                Only tidies the list. These connections are still captured and still
                                follow your rules. Bring them back from the Hidden badge.
                            </p>
                            <div class="flex flex-wrap gap-2">
                                <Btn
                                    v-for="o in hideOptions(selected)"
                                    :key="o.kind + o.value"
                                    size="sm"
                                    :icon="IconEyeOff"
                                    @click="hide({ kind: o.kind, value: o.value })"
                                >
                                    {{ o.label }}
                                </Btn>
                            </div>
                        </div>
                        <div
                            v-if="selected.exe"
                            class="flex flex-col gap-2 border-t border-line pt-3"
                        >
                            <div class="text-xs font-semibold text-ink">
                                Never capture this program
                            </div>
                            <p v-if="onBypass.includes(selected.exe)" class="m-0 text-xs text-soft">
                                {{ exeName(selected.exe) }} is on the bypass list, so it is never
                                captured and rules do not apply to it.
                                <RouterLink
                                    :to="{ name: 'settings' }"
                                    class="text-accent hover:underline"
                                >
                                    Remove it in Settings
                                </RouterLink>
                            </p>
                            <template v-else>
                                <p class="m-0 text-xs text-soft">
                                    Only for the proxy program itself (sing-box, xray). It then
                                    skips every rule.
                                </p>
                                <Btn
                                    v-if="!bypassConfirm"
                                    size="sm"
                                    class="self-start"
                                    @click="bypassConfirm = true"
                                >
                                    Add {{ exeName(selected.exe) }} to bypass…
                                </Btn>
                                <div
                                    v-else
                                    role="alert"
                                    class="flex flex-col gap-2 rounded-lg border border-line-strong bg-raised p-3"
                                >
                                    <p class="m-0 text-xs text-warn">
                                        {{ bypassWarning(selected.exe) }}
                                    </p>
                                    <p class="m-0 font-mono text-[11px] break-all text-muted">
                                        {{ selected.exe }}
                                    </p>
                                    <div class="flex gap-2">
                                        <Btn
                                            size="sm"
                                            tone="danger"
                                            :loading="bypassSaving"
                                            @click="addBypass"
                                        >
                                            Add to bypass
                                        </Btn>
                                        <Btn size="sm" @click="bypassConfirm = false">Cancel</Btn>
                                    </div>
                                </div>
                            </template>
                        </div>
                    </div>
                </details>
            </div>
        </template>
        <div v-else-if="!error" class="text-muted">Loading…</div>

        <!-- always in reach: the answer to step 2 -->
        <template v-if="selected" #footer>
            <div
                v-if="toast"
                role="status"
                aria-live="polite"
                class="mb-3 flex items-center gap-2.5 rounded-lg border border-[#2d6b48] bg-[#183324] px-3 py-2.5 text-xs text-[#bff0d4]"
            >
                <span class="flex-1">{{ toast.text }}</span>
                <button type="button" class="text-proxy hover:underline" @click="undo">Undo</button>
            </div>
            <div class="mb-2 text-xs font-semibold text-ink">
                {{
                    chosenParts.length
                        ? "What should happen to it? This creates the rule."
                        : "Tick at least one thing above to cover."
                }}
            </div>
            <div class="grid gap-2 [grid-template-columns:repeat(auto-fit,minmax(130px,1fr))]">
                <Btn
                    v-for="p in live.status?.proxies ?? []"
                    :key="p.proxy.id"
                    tone="proxy"
                    class="!h-11"
                    :loading="saving === `via ${p.proxy.name}`"
                    :disabled="!chosenParts.length"
                    @click="
                        makeRule({ type: 'proxy', proxy_id: p.proxy.id }, `via ${p.proxy.name}`)
                    "
                >
                    Send via {{ p.proxy.name }}
                </Btn>
                <Btn
                    tone="direct"
                    class="!h-11"
                    :loading="saving === 'direct'"
                    :disabled="!chosenParts.length"
                    @click="makeRule({ type: 'direct' }, 'direct')"
                    >Allow direct</Btn
                >
                <Btn
                    tone="danger"
                    class="!h-11 !border-[#6b2d2d] !bg-[rgba(255,107,107,0.1)] font-semibold"
                    :loading="saving === 'block'"
                    :disabled="!chosenParts.length"
                    @click="makeRule({ type: 'block' }, 'block')"
                    >Block</Btn
                >
            </div>
        </template>
    </Drawer>

    <Modal v-model="hiddenDialog" title="Hidden from the list">
        <p class="m-0 mb-3 text-xs text-soft">
            These connections are not drawn here, but they are still captured and follow your rules.
        </p>
        <ul class="m-0 flex list-none flex-col gap-2 p-0">
            <li
                v-for="h in hiddenRows"
                :key="h.rule.kind + h.rule.value"
                class="flex items-center gap-3 rounded-lg border border-line bg-raised px-3 py-2"
            >
                <span class="flex min-w-0 flex-1 flex-col">
                    <span class="truncate font-mono text-sm" :title="h.rule.value">{{
                        h.text
                    }}</span>
                    <span class="text-[11px] text-muted"
                        >{{ h.kind }} · hides {{ plural(h.count, "connection") }} now</span
                    >
                </span>
                <Btn size="sm" :icon="IconEye" @click="unhide(h.rule)">Show</Btn>
            </li>
        </ul>
        <template #footer>
            <Btn size="sm" @click="unhideAll">Show all</Btn>
            <Btn size="sm" @click="hiddenDialog = false">Close</Btn>
        </template>
    </Modal>
</template>
