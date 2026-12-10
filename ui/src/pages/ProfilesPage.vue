<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Empty from "@/components/Empty.vue";
import ExportProfile from "@/components/ExportProfile.vue";
import Field from "@/components/Field.vue";
import ImportProfile from "@/components/ImportProfile.vue";
import Modal from "@/components/Modal.vue";
import PageHeader from "@/components/PageHeader.vue";
import RouteBadge from "@/components/RouteBadge.vue";
import SelectInput from "@/components/SelectInput.vue";
import TextInput from "@/components/TextInput.vue";

import {
    IconAdd,
    IconDelete,
    IconEdit,
    IconExport,
    IconImport,
    IconProfiles,
    IconSwap,
} from "@/icons";
import { plural } from "@/modules/format";
import {
    type ActionKind,
    KIND_TEXT,
    actionOf,
    isVirtual,
    kindOf,
    nameError,
    usedByText,
} from "@/modules/profiles";
import { ApiError, api } from "@/modules/transport";
import type { Action, ProfileList } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

type Profile = ProfileList["profiles"][number];

const live = useLiveStore();
const data = ref<ProfileList | null>(null);
const error = ref("");
const busy = ref("");

const form = ref(false);
const editing = ref<Profile | null>(null);
const name = ref("");
const kind = ref<ActionKind>("direct");
const asVirtual = ref(false);
const proxyId = ref("");
const touched = ref(false);
const saving = ref(false);
const formError = ref("");
const confirmDelete = ref<Profile | null>(null);
const confirmSwitch = ref<Profile | null>(null);
const exporting = ref<Profile | null>(null);
const exportOpen = ref(false);
const importing = ref(false);

function openExport(p: Profile) {
    exporting.value = p;
    exportOpen.value = true;
}

async function imported() {
    await Promise.all([load(), live.loadStatus(), live.loadNames()]);
}

const proxies = computed(() => live.status?.proxies ?? []);
const profiles = computed(() => data.value?.profiles ?? []);
const proxyName = (id: string) => proxies.value.find((p) => p.proxy.id === id)?.proxy.name ?? id;
const nameErr = computed(() =>
    nameError(
        name.value,
        profiles.value.filter((p) => p.id !== editing.value?.id).map((p) => p.name),
    ),
);
const actionOk = computed(() => kind.value !== "proxy" || !!proxyId.value);

async function load() {
    try {
        data.value = await api<ProfileList>("GET", "/profiles");
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not load the profiles";
    }
}
onMounted(load);

function openForm(p: Profile | null) {
    editing.value = p;
    name.value = p?.name ?? "";
    asVirtual.value = p ? isVirtual(p) : false;
    const a = p?.default_action as Action | undefined;
    kind.value = a ? kindOf(a) : "direct";
    proxyId.value = a?.type === "proxy" ? a.proxy_id : (proxies.value[0]?.proxy.id ?? "");
    touched.value = false;
    formError.value = "";
    form.value = true;
}

async function save() {
    touched.value = true;
    if (nameErr.value || !actionOk.value) return;
    saving.value = true;
    formError.value = "";
    try {
        const body = {
            name: name.value.trim(),
            default_action: actionOf(kind.value, proxyId.value),
            ...(editing.value ? {} : { kind: asVirtual.value ? "virtual" : "normal" }),
        };
        if (editing.value) await api("PATCH", `/profiles/${editing.value.id}`, body);
        else await api("POST", "/profiles", body);
        form.value = false;
        await Promise.all([load(), live.loadStatus()]);
    } catch (e) {
        formError.value = e instanceof ApiError ? e.message : "Could not save the profile";
    } finally {
        saving.value = false;
    }
}

/** The one-click switch of a virtual profile: everything that points at it follows. */
async function point(p: Profile, to: Action) {
    busy.value = p.id;
    error.value = "";
    try {
        await api("POST", `/profiles/${p.id}/point`, to);
        await Promise.all([load(), live.loadStatus()]);
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not switch the destination";
    } finally {
        busy.value = "";
    }
}
const isPointed = (p: Profile, to: Action) => {
    const a = p.default_action as Action;
    return a.type === to.type && (a.type !== "proxy" || a.proxy_id === (to as typeof a).proxy_id);
};
const choices = computed<{ label: string; to: Action }[]>(() => [
    ...proxies.value.map((p) => ({
        label: p.proxy.name,
        to: { type: "proxy", proxy_id: p.proxy.id } as Action,
    })),
    { label: "Direct", to: { type: "direct" } as Action },
    { label: "Block", to: { type: "block" } as Action },
]);

async function activate() {
    const p = confirmSwitch.value;
    if (!p) return;
    busy.value = p.id;
    try {
        await api("POST", `/profiles/${p.id}/activate`);
        confirmSwitch.value = null;
        await Promise.all([load(), live.loadStatus()]);
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not switch the profile";
        confirmSwitch.value = null;
    } finally {
        busy.value = "";
    }
}

async function remove() {
    const p = confirmDelete.value;
    if (!p) return;
    busy.value = p.id;
    try {
        await api("DELETE", `/profiles/${p.id}`);
        confirmDelete.value = null;
        await load();
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not delete the profile";
        confirmDelete.value = null;
    } finally {
        busy.value = "";
    }
}
</script>

<template>
    <PageHeader title="Profiles">
        <template #meta>
            <span class="text-xs text-muted">Each profile is a complete network behaviour</span>
        </template>
        <Btn :icon="IconImport" @click="importing = true">Import</Btn>
        <Btn tone="primary" :icon="IconAdd" @click="openForm(null)">New profile</Btn>
    </PageHeader>

    <div class="flex flex-col gap-3 px-4 md:px-6 py-4">
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>
        <Empty v-if="data && !profiles.length" :icon="IconProfiles" title="No profiles" />
        <ul
            class="m-0 grid list-none gap-3 p-0 [grid-template-columns:repeat(auto-fill,minmax(min(100%,340px),1fr))]"
        >
            <li
                v-for="p in profiles"
                :key="p.id"
                class="flex flex-col gap-3 rounded-[10px] border bg-card p-4"
                :class="p.id === data?.active ? 'border-accent' : 'border-line'"
            >
                <div class="flex items-start gap-3">
                    <span
                        class="mt-1 size-2.5 shrink-0 rounded-full bg-muted"
                        :style="p.color ? { background: p.color } : undefined"
                    />
                    <div class="min-w-0 flex-1">
                        <div class="truncate font-semibold">{{ p.name }}</div>
                        <div class="text-xs text-muted">
                            {{
                                isVirtual(p) ? usedByText(p.used_by ?? 0) : plural(p.rules, "rule")
                            }}
                        </div>
                    </div>
                    <Badge v-if="isVirtual(p)" tone="proxy">Virtual</Badge>
                    <Badge v-if="p.id === data?.active" tone="accent">Active</Badge>
                </div>
                <div v-if="isVirtual(p)" class="flex flex-col gap-2">
                    <div class="flex items-center gap-1.5 text-xs text-soft">
                        <IconSwap class="size-3.5" /> Everything that uses it goes to:
                    </div>
                    <div
                        class="flex flex-wrap gap-1.5"
                        role="group"
                        :aria-label="`Where ${p.name} points`"
                    >
                        <button
                            v-for="c in choices"
                            :key="c.label"
                            type="button"
                            :disabled="busy === p.id"
                            :aria-pressed="isPointed(p, c.to)"
                            class="rounded-md border px-2.5 py-1 text-xs font-semibold disabled:opacity-50"
                            :class="
                                isPointed(p, c.to)
                                    ? 'border-accent bg-accent-soft text-accent'
                                    : 'border-line-strong bg-raised hover:brightness-110'
                            "
                            @click="!isPointed(p, c.to) && point(p, c.to)"
                        >
                            {{ c.label }}
                        </button>
                    </div>
                </div>
                <div v-else class="flex items-center gap-2 text-xs text-soft">
                    <span>When no rule matches:</span>
                    <RouteBadge
                        :action="p.default_action as Action"
                        :label="
                            (p.default_action as Action).type === 'proxy'
                                ? `Via ${proxyName((p.default_action as { proxy_id: string }).proxy_id)}`
                                : undefined
                        "
                    />
                </div>
                <div class="mt-auto flex flex-wrap gap-2">
                    <Btn
                        v-if="p.id !== data?.active && !isVirtual(p)"
                        size="sm"
                        tone="primary"
                        :loading="busy === p.id"
                        @click="confirmSwitch = p"
                        >Use this profile</Btn
                    >
                    <Btn size="sm" :icon="IconEdit" @click="openForm(p)">Edit</Btn>
                    <Btn size="sm" :icon="IconExport" @click="openExport(p)">Export</Btn>
                    <Btn
                        v-if="p.id !== data?.active"
                        size="sm"
                        tone="ghost"
                        :icon="IconDelete"
                        :aria-label="`Delete ${p.name}`"
                        @click="confirmDelete = p"
                        >Delete</Btn
                    >
                </div>
            </li>
        </ul>
    </div>

    <ExportProfile v-model="exportOpen" :profile="exporting" />
    <ImportProfile
        v-model="importing"
        :proxies="proxies"
        :profiles="profiles"
        @imported="imported"
    />

    <Modal v-model="form" :title="editing ? `Edit ${editing.name}` : 'New profile'">
        <form class="flex flex-col gap-3" novalidate @submit.prevent="save">
            <Field label="Name" for="pf-name" :error="touched ? nameErr : undefined">
                <TextInput id="pf-name" v-model="name" placeholder="Work" autocomplete="off" />
            </Field>
            <div v-if="!editing" class="flex gap-2" role="group" aria-label="Kind of profile">
                <button
                    v-for="o in [
                        { v: false, t: 'Normal', d: 'Its own rules and a default' },
                        { v: true, t: 'Virtual', d: 'A named destination rules can share' },
                    ]"
                    :key="o.t"
                    type="button"
                    :aria-pressed="asVirtual === o.v"
                    class="flex flex-1 flex-col gap-0.5 rounded-lg border p-3 text-start"
                    :class="
                        asVirtual === o.v
                            ? 'border-accent bg-accent-soft'
                            : 'border-line-strong bg-raised hover:brightness-110'
                    "
                    @click="asVirtual = o.v"
                >
                    <span class="font-semibold">{{ o.t }}</span>
                    <span class="text-xs text-soft">{{ o.d }}</span>
                </button>
            </div>
            <p v-if="asVirtual" class="m-0 text-xs text-muted">
                Rules send traffic to a virtual profile instead of to one proxy. Later, one click on
                the profile moves all of those rules to another proxy, to Direct, or to Block.
            </p>
            <div class="text-xs font-semibold text-soft">
                {{
                    asVirtual
                        ? "Where it points now"
                        : "Network access mode: what happens to a connection no rule matches"
                }}
            </div>
            <button
                v-for="(k, id) in KIND_TEXT"
                :key="id"
                type="button"
                :disabled="id === 'proxy' && !proxies.length"
                :aria-pressed="kind === id"
                class="flex flex-col gap-0.5 rounded-lg border p-3 text-start disabled:opacity-50"
                :class="
                    kind === id
                        ? 'border-accent bg-accent-soft'
                        : 'border-line-strong bg-raised hover:brightness-110'
                "
                @click="kind = id"
            >
                <span class="font-semibold">{{ k.title }}</span>
                <span class="text-xs text-soft">{{
                    id === "proxy" && !proxies.length ? "Add a proxy first" : k.text
                }}</span>
            </button>
            <Field v-if="kind === 'proxy'" label="Proxy" for="pf-proxy">
                <SelectInput
                    id="pf-proxy"
                    v-model="proxyId"
                    :options="proxies.map((p) => ({ value: p.proxy.id, label: p.proxy.name }))"
                />
            </Field>
            <p
                v-if="formError"
                role="alert"
                class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
            >
                {{ formError }}
            </p>
            <button type="submit" class="hidden" tabindex="-1" aria-hidden="true" />
        </form>
        <template #footer>
            <Btn tone="ghost" @click="form = false">Cancel</Btn>
            <Btn tone="primary" :loading="saving" @click="save">{{
                editing ? "Save changes" : "Create profile"
            }}</Btn>
        </template>
    </Modal>

    <Modal
        :model-value="!!confirmSwitch"
        :title="`Switch to ${confirmSwitch?.name}?`"
        @update:model-value="confirmSwitch = null"
    >
        <p class="m-0 text-sm">
            The rules and the default behaviour of <b>{{ confirmSwitch?.name }}</b> apply to new
            connections straight away. Connections that are already open keep their route.
        </p>
        <template #footer>
            <Btn tone="ghost" @click="confirmSwitch = null">Cancel</Btn>
            <Btn tone="primary" :loading="busy === confirmSwitch?.id" @click="activate">Switch</Btn>
        </template>
    </Modal>

    <Modal
        :model-value="!!confirmDelete"
        title="Delete this profile?"
        @update:model-value="confirmDelete = null"
    >
        <p class="m-0 text-sm">
            <b>{{ confirmDelete?.name }}</b> and its
            {{ plural(confirmDelete?.rules ?? 0, "rule") }} will be removed.
        </p>
        <template #footer>
            <Btn tone="ghost" @click="confirmDelete = null">Cancel</Btn>
            <Btn tone="danger" :loading="busy === confirmDelete?.id" @click="remove"
                >Delete profile</Btn
            >
        </template>
    </Modal>
</template>
