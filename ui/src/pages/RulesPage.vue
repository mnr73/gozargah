<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Empty from "@/components/Empty.vue";
import ImportRules from "@/components/ImportRules.vue";
import Modal from "@/components/Modal.vue";
import PageHeader from "@/components/PageHeader.vue";
import RouteBadge from "@/components/RouteBadge.vue";
import RuleWizard from "@/components/RuleWizard.vue";
import Switch from "@/components/Switch.vue";
import TextInput from "@/components/TextInput.vue";

import {
    IconAdd,
    IconDelete,
    IconDrag,
    IconEdit,
    IconImport,
    IconRules,
    IconSearch,
} from "@/icons";
import { useDragReorder } from "@/modules/dragReorder";
import { destinations } from "@/modules/profiles";
import { describeMatchers, movePlan, sortedRules } from "@/modules/rules";
import { ApiError, api } from "@/modules/transport";
import type { ProfileList, Rule, RuleList } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const data = ref<RuleList | null>(null);
const search = ref("");
const error = ref("");
const wizard = ref(false);
const importing = ref(false);
const profileList = ref<ProfileList | null>(null);
const targets = computed(() => destinations(profileList.value?.profiles ?? []));
const profileName = (id: string) =>
    profileList.value?.profiles.find((p) => p.id === id)?.name ?? id;
const editRule = ref<Rule | null>(null);
const confirmDelete = ref<Rule | null>(null);
const busy = ref("");

const proxies = computed(() => live.status?.proxies ?? []);
const rules = computed(() => sortedRules(data.value?.rules ?? []));
const shown = computed(() => {
    const q = search.value.trim().toLowerCase();
    if (!q) return rules.value;
    return rules.value.filter((r) =>
        `${r.id} ${describeMatchers(r.matchers)} ${r.note ?? ""} ${r.action.type}`
            .toLowerCase()
            .includes(q),
    );
});
const proxyName = (id: string) => proxies.value.find((p) => p.proxy.id === id)?.proxy.name ?? id;
const hits = computed(() => {
    // how many connections each rule decided, from the live table (the last ~1000 connections, not 24 h)
    const m = new Map<string, number>();
    for (const c of live.conns) if (c.rule_id) m.set(c.rule_id, (m.get(c.rule_id) ?? 0) + 1);
    return m;
});
const defaultText = computed(() => {
    const a = data.value?.default_action;
    return !a
        ? ""
        : a.type === "proxy"
          ? `Send through ${proxyName(a.proxy_id)}`
          : a.type === "direct"
            ? "Connect directly"
            : "Block";
});

async function load() {
    try {
        data.value = await api<RuleList>("GET", "/rules");
        error.value = "";
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not load the rules";
    }
}
async function loadProfiles() {
    try {
        profileList.value = await api<ProfileList>("GET", "/profiles");
    } catch {
        // only used to name the virtual profiles a rule points at; the rules stay usable without it
    }
}
onMounted(() => {
    void load();
    void loadProfiles();
});

function create() {
    editRule.value = null;
    wizard.value = true;
}
function edit(r: Rule) {
    editRule.value = r;
    wizard.value = true;
}

async function toggle(r: Rule, enabled: boolean) {
    busy.value = r.id;
    try {
        await api("POST", `/rules/${r.id}/enabled`, { enabled });
        await load();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not change the rule";
    } finally {
        busy.value = "";
    }
}

async function remove() {
    const r = confirmDelete.value;
    if (!r) return;
    busy.value = r.id;
    try {
        await api("DELETE", `/rules/${r.id}`);
        confirmDelete.value = null;
        await load();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not delete the rule";
    } finally {
        busy.value = "";
    }
}

/** Save a drag: the rows already show the new order, this makes it the real one. */
async function saveOrder(moved: Rule, index: number) {
    const plan = movePlan(rules.value, moved.id, index);
    busy.value = moved.id;
    error.value = "";
    try {
        for (const c of plan) await api("POST", `/rules/${c.id}/move`, { priority: c.priority });
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not reorder the rules";
    } finally {
        busy.value = "";
        await load();
    }
}
const reorder = useDragReorder(shown, saveOrder);
const rows = computed(() => (search.value ? shown.value : reorder.list()));

const gridCols = "grid-cols-[28px_52px_minmax(160px,1.6fr)_minmax(140px,1fr)_130px_92px_88px]";
</script>

<template>
    <PageHeader title="Routing Rules">
        <template #meta>
            <span class="text-xs text-muted"
                >{{ live.status?.profile_name }} · {{ rules.length }} rules</span
            >
        </template>
        <TextInput
            v-model="search"
            :icon="IconSearch"
            placeholder="Search rules"
            class="w-[220px] max-w-full"
            aria-label="Search rules"
        />
        <Btn :icon="IconImport" @click="importing = true">Add a list</Btn>
        <Btn tone="primary" :icon="IconAdd" @click="create">New rule</Btn>
    </PageHeader>

    <div class="flex flex-col gap-3 px-4 md:px-6 py-4">
        <p class="m-0 text-xs text-soft">
            Rules are checked <b class="text-ink">top to bottom</b>. The
            <b class="text-ink">first match</b> decides. If nothing matches, the profile's default
            applies: <b class="text-ink">{{ defaultText }}</b>.
            <RouterLink to="/profiles">Change default</RouterLink>
        </p>
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>

        <div class="overflow-x-auto rounded-[10px] border border-line bg-card">
            <div class="min-w-[760px]">
                <div
                    class="grid items-center gap-3 border-b border-line bg-header px-3 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase"
                    :class="gridCols"
                >
                    <span /><span>#</span><span>Rule</span><span>Matches when</span
                    ><span>Action</span><span>Hits</span><span class="text-end">On</span>
                </div>

                <Empty v-if="data && !rules.length" :icon="IconRules" title="No rules yet">
                    Without rules everything follows the profile's default. Create a rule to send an
                    app or a site somewhere else.
                    <template #action
                        ><Btn tone="primary" :icon="IconAdd" @click="create"
                            >New rule</Btn
                        ></template
                    >
                </Empty>
                <div v-else-if="!data" class="p-6 text-muted">Loading…</div>

                <template v-for="(r, i) in rows" :key="r.id">
                    <div
                        class="group grid items-center gap-3 border-b border-line-soft px-3 py-2.5"
                        :class="[
                            gridCols,
                            !r.enabled && 'opacity-55',
                            reorder.dragging.value?.id === r.id && 'bg-accent-soft opacity-70',
                        ]"
                        :draggable="!search && !busy"
                        @dragstart="reorder.onDragStart(i, $event)"
                        @dragover="reorder.onDragOver(i, $event)"
                        @drop="reorder.onDrop($event)"
                        @dragend="reorder.onDragEnd()"
                    >
                        <span
                            class="text-muted"
                            :class="search ? 'opacity-30' : 'cursor-grab'"
                            :title="search ? 'Clear the search to reorder' : 'Drag to reorder'"
                            ><IconDrag class="size-4"
                        /></span>
                        <span class="font-mono text-xs text-muted">{{ i + 1 }}</span>
                        <span class="flex min-w-0 flex-col">
                            <span class="truncate font-semibold" :class="!r.note && 'text-soft'">{{
                                r.note || "Unnamed rule"
                            }}</span>
                            <span class="font-mono text-[11px] text-muted">{{ r.id }}</span>
                        </span>
                        <span class="text-xs break-words text-soft">{{
                            describeMatchers(r.matchers)
                        }}</span>
                        <RouteBadge
                            :action="r.action"
                            :label="
                                r.action.type === 'proxy'
                                    ? `Via ${proxyName(r.action.proxy_id)}`
                                    : r.action.type === 'profile'
                                      ? `To ${profileName(r.action.profile_id)}`
                                      : undefined
                            "
                            class="self-start"
                        />
                        <span class="font-mono text-xs text-soft">{{ hits.get(r.id) ?? 0 }}</span>
                        <span class="flex items-center justify-end gap-1">
                            <button
                                type="button"
                                :aria-label="`Edit rule ${r.id}`"
                                class="grid size-7 place-items-center rounded-md text-soft opacity-0 group-hover:opacity-100 hover:bg-raised focus-visible:opacity-100"
                                @click="edit(r)"
                            >
                                <IconEdit class="size-4" />
                            </button>
                            <button
                                type="button"
                                :aria-label="`Delete rule ${r.id}`"
                                class="grid size-7 place-items-center rounded-md text-soft opacity-0 group-hover:opacity-100 hover:bg-raised focus-visible:opacity-100"
                                @click="confirmDelete = r"
                            >
                                <IconDelete class="size-4" />
                            </button>
                            <Switch
                                :model-value="r.enabled"
                                :label="`Rule ${r.id} is active`"
                                :disabled="busy === r.id"
                                @update:model-value="toggle(r, $event)"
                            />
                        </span>
                    </div>
                </template>

                <div
                    v-if="data"
                    class="grid items-center gap-3 bg-header px-3 py-2.5"
                    :class="gridCols"
                >
                    <span /><span class="font-mono text-xs text-muted">end</span>
                    <span class="flex flex-col"
                        ><span class="font-semibold">Default policy</span
                        ><span class="text-[11px] text-muted"
                            >Applies when no rule matches</span
                        ></span
                    >
                    <span class="text-xs text-soft">Anything not matched above</span>
                    <RouteBadge
                        v-if="data.default_action"
                        :action="data.default_action"
                        :label="defaultText"
                        class="self-start"
                    />
                    <span /><span />
                </div>
            </div>
        </div>
        <div v-if="search" class="text-xs text-muted">
            Showing {{ shown.length }} of {{ rules.length }}.
            <Badge tone="neutral">Reordering is off while searching</Badge>
        </div>
    </div>

    <RuleWizard
        v-model="wizard"
        :proxies="proxies"
        :destinations="targets"
        :rule="editRule"
        @saved="load"
    />
    <ImportRules v-model="importing" :proxies="proxies" :destinations="targets" @imported="load" />

    <Modal
        :model-value="!!confirmDelete"
        title="Delete this rule?"
        @update:model-value="confirmDelete = null"
    >
        <p class="m-0 text-sm">
            <b>{{ confirmDelete?.note || confirmDelete?.id }}</b> ({{
                confirmDelete && describeMatchers(confirmDelete.matchers)
            }}) will stop applying to new connections straight away.
        </p>
        <template #footer>
            <Btn tone="ghost" @click="confirmDelete = null">Cancel</Btn>
            <Btn tone="danger" :loading="busy === confirmDelete?.id" @click="remove"
                >Delete rule</Btn
            >
        </template>
    </Modal>
</template>
