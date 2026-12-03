<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Empty from "@/components/Empty.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import PageHeader from "@/components/PageHeader.vue";
import RouteBadge from "@/components/RouteBadge.vue";
import SelectInput from "@/components/SelectInput.vue";
import TextInput from "@/components/TextInput.vue";

import { IconAdd, IconDelete, IconEdit, IconProfiles } from "@/icons";
import { plural } from "@/modules/format";
import { type ActionKind, KIND_TEXT, actionOf, kindOf, nameError } from "@/modules/profiles";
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
const proxyId = ref("");
const touched = ref(false);
const saving = ref(false);
const formError = ref("");
const confirmDelete = ref<Profile | null>(null);
const confirmSwitch = ref<Profile | null>(null);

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
                        <div class="text-xs text-muted">{{ plural(p.rules, "rule") }}</div>
                    </div>
                    <Badge v-if="p.id === data?.active" tone="accent">Active</Badge>
                </div>
                <div class="flex items-center gap-2 text-xs text-soft">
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
                        v-if="p.id !== data?.active"
                        size="sm"
                        tone="primary"
                        :loading="busy === p.id"
                        @click="confirmSwitch = p"
                        >Use this profile</Btn
                    >
                    <Btn size="sm" :icon="IconEdit" @click="openForm(p)">Edit</Btn>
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

    <Modal v-model="form" :title="editing ? `Edit ${editing.name}` : 'New profile'">
        <form class="flex flex-col gap-3" novalidate @submit.prevent="save">
            <Field label="Name" for="pf-name" :error="touched ? nameErr : undefined">
                <TextInput id="pf-name" v-model="name" placeholder="Work" autocomplete="off" />
            </Field>
            <div class="text-xs font-semibold text-soft">
                Network access mode: what happens to a connection no rule matches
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
