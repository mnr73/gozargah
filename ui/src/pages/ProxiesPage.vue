<script setup lang="ts">
import { computed, ref } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Dot from "@/components/Dot.vue";
import Empty from "@/components/Empty.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import PageHeader from "@/components/PageHeader.vue";
import SelectInput from "@/components/SelectInput.vue";
import TextInput from "@/components/TextInput.vue";

import { IconAdd, IconDelete, IconEdit, IconProxies, IconRefresh } from "@/icons";
import { ago, plural } from "@/modules/format";
import {
    KIND_LABEL,
    type ProxyDraft,
    emptyDraft,
    healthText,
    healthTone,
    toDraft,
    toInput,
    validate,
} from "@/modules/proxies";
import { ApiError, api } from "@/modules/transport";
import type { ProxyHealth, ProxyStatus } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const proxies = computed<ProxyStatus[]>(() => live.status?.proxies ?? []);
const testing = ref<Record<string, boolean>>({});
const fresh = ref<Record<string, ProxyHealth>>({}); // results of "Test" that are newer than the last status push
const error = ref("");

const form = ref(false);
const editingId = ref<string | null>(null);
const draft = ref<ProxyDraft>(emptyDraft());
const hadPassword = ref(false);
const touched = ref(false);
const saving = ref(false);
const formError = ref("");
const confirmDelete = ref<ProxyStatus | null>(null);
const deleting = ref(false);
const deleteError = ref("");

const errors = computed(() => validate(draft.value));
const valid = computed(() => Object.keys(errors.value).length === 0);
const health = (p: ProxyStatus) => fresh.value[p.proxy.id] ?? p.health;

const kinds = Object.entries(KIND_LABEL).map(([value, label]) => ({ value, label }));
const udpOptions = [
    { value: "auto", label: "Automatic: use it if the proxy supports it" },
    { value: "on", label: "Always try UDP" },
    { value: "off", label: "Never: block UDP for this proxy" },
];

function add() {
    editingId.value = null;
    draft.value = emptyDraft();
    hadPassword.value = false;
    touched.value = false;
    formError.value = "";
    form.value = true;
}
function edit(p: ProxyStatus) {
    editingId.value = p.proxy.id;
    draft.value = toDraft(p.proxy);
    hadPassword.value = p.proxy.has_password;
    touched.value = false;
    formError.value = "";
    form.value = true;
}

async function save() {
    touched.value = true;
    if (!valid.value) return;
    saving.value = true;
    formError.value = "";
    try {
        const body = toInput(draft.value, !!editingId.value);
        if (editingId.value) await api("PUT", `/proxies/${editingId.value}`, body);
        else await api("POST", "/proxies", body);
        form.value = false;
        await live.loadStatus();
    } catch (e) {
        formError.value = e instanceof ApiError ? e.message : "Could not save the proxy";
    } finally {
        saving.value = false;
    }
}

async function test(p: ProxyStatus) {
    testing.value[p.proxy.id] = true;
    error.value = "";
    try {
        fresh.value[p.proxy.id] = await api<ProxyHealth>("POST", `/proxies/${p.proxy.id}/test`);
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "The test could not run";
    } finally {
        testing.value[p.proxy.id] = false;
    }
}

async function remove() {
    const p = confirmDelete.value;
    if (!p) return;
    deleting.value = true;
    deleteError.value = "";
    try {
        await api("DELETE", `/proxies/${p.proxy.id}`);
        confirmDelete.value = null;
        await live.loadStatus();
    } catch (e) {
        // the daemon refuses while a rule, the default action or the DNS route still uses this proxy, and says which
        deleteError.value = e instanceof ApiError ? e.message : "Could not delete the proxy";
    } finally {
        deleting.value = false;
    }
}
</script>

<template>
    <PageHeader title="Proxies">
        <template #meta>
            <span class="text-xs text-muted">{{ plural(proxies.length, "proxy", "proxies") }}</span>
        </template>
        <Btn tone="primary" :icon="IconAdd" @click="add">Add proxy</Btn>
    </PageHeader>

    <div class="flex flex-col gap-3 px-4 md:px-6 py-4">
        <p class="m-0 text-xs text-soft">
            Gozargah sends traffic to proxies that already run on your machine or network (for
            example v2rayN or sing-box). It does not implement any proxy protocol itself.
            <b class="text-ink"
                >If a proxy is down, traffic that should use it is blocked, never sent directly.</b
            >
        </p>
        <p
            v-if="error"
            role="alert"
            class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>

        <Empty v-if="live.loaded && !proxies.length" :icon="IconProxies" title="No proxies yet">
            Add the address of your local proxy, such as 127.0.0.1:10808, then create rules that use
            it.
            <template #action
                ><Btn tone="primary" :icon="IconAdd" @click="add">Add proxy</Btn></template
            >
        </Empty>

        <ul
            class="m-0 grid list-none gap-3 p-0 [grid-template-columns:repeat(auto-fill,minmax(min(100%,340px),1fr))]"
        >
            <li
                v-for="p in proxies"
                :key="p.proxy.id"
                class="flex flex-col gap-3 rounded-[10px] border border-line bg-card p-4"
            >
                <div class="flex items-start gap-3">
                    <Dot :tone="healthTone(health(p))" class="mt-1.5" />
                    <div class="min-w-0 flex-1">
                        <div class="truncate font-semibold">{{ p.proxy.name }}</div>
                        <div class="font-mono text-xs text-muted">
                            {{ p.proxy.host }}:{{ p.proxy.port }}
                        </div>
                    </div>
                    <Badge>{{ KIND_LABEL[p.proxy.kind] ?? p.proxy.kind }}</Badge>
                </div>
                <div class="flex flex-col gap-1 text-xs">
                    <div :class="healthTone(health(p)) === 'bad' ? 'text-block' : 'text-soft'">
                        {{ healthText(health(p)) }}
                    </div>
                    <div v-if="health(p).exit_ip" class="text-soft">
                        Exit address <span class="font-mono text-ink">{{ health(p).exit_ip }}</span>
                    </div>
                    <div v-if="health(p).udp != null" class="text-soft">
                        UDP {{ health(p).udp ? "supported" : "not supported" }}
                    </div>
                    <div
                        v-if="health(p).last_error && healthTone(health(p)) === 'bad'"
                        class="font-mono break-words text-muted"
                    >
                        {{ health(p).last_error }}
                    </div>
                    <div v-if="health(p).last_ok_ms" class="text-muted">
                        Last worked {{ ago(health(p).last_ok_ms!, live.now) }}
                    </div>
                    <div v-if="p.proxy.username" class="text-muted">
                        Signs in as {{ p.proxy.username
                        }}{{ p.proxy.has_password ? " (password saved)" : "" }}
                    </div>
                </div>
                <div class="mt-auto flex flex-wrap gap-2">
                    <Btn
                        size="sm"
                        :icon="IconRefresh"
                        :loading="testing[p.proxy.id]"
                        @click="test(p)"
                        >Test now</Btn
                    >
                    <Btn size="sm" :icon="IconEdit" @click="edit(p)">Edit</Btn>
                    <Btn
                        size="sm"
                        tone="ghost"
                        :icon="IconDelete"
                        :aria-label="`Delete ${p.proxy.name}`"
                        @click="((deleteError = ''), (confirmDelete = p))"
                        >Delete</Btn
                    >
                </div>
            </li>
        </ul>
    </div>

    <Modal v-model="form" :title="editingId ? `Edit ${draft.name || 'proxy'}` : 'Add proxy'">
        <form class="flex flex-col gap-3" novalidate @submit.prevent="save">
            <Field label="Name" for="px-name" :error="touched ? errors.name : undefined">
                <TextInput
                    id="px-name"
                    v-model="draft.name"
                    placeholder="v2rayN"
                    autocomplete="off"
                />
            </Field>
            <Field label="Type" for="px-kind">
                <SelectInput id="px-kind" v-model="draft.kind" :options="kinds" />
            </Field>
            <div class="grid grid-cols-[1fr_110px] gap-3">
                <Field label="Address" for="px-host" :error="touched ? errors.host : undefined">
                    <TextInput id="px-host" v-model="draft.host" mono autocomplete="off" />
                </Field>
                <Field label="Port" for="px-port" :error="touched ? errors.port : undefined">
                    <TextInput id="px-port" v-model="draft.port" mono autocomplete="off" />
                </Field>
            </div>
            <div class="grid grid-cols-2 gap-3">
                <Field label="Username" for="px-user" hint="Only if the proxy asks for one">
                    <TextInput id="px-user" v-model="draft.username" autocomplete="off" />
                </Field>
                <Field
                    label="Password"
                    for="px-pass"
                    :hint="hadPassword ? 'Leave empty to keep the saved password' : undefined"
                >
                    <TextInput
                        id="px-pass"
                        v-model="draft.password"
                        type="password"
                        autocomplete="new-password"
                    />
                </Field>
            </div>
            <Field label="UDP" for="px-udp" hint="Needed for QUIC, games and voice. SOCKS5 only.">
                <SelectInput id="px-udp" v-model="draft.udp" :options="udpOptions" />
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
                editingId ? "Save changes" : "Add proxy"
            }}</Btn>
        </template>
    </Modal>

    <Modal
        :model-value="!!confirmDelete"
        title="Delete this proxy?"
        @update:model-value="confirmDelete = null"
    >
        <p class="m-0 text-sm">
            <b>{{ confirmDelete?.proxy.name }}</b> ({{ confirmDelete?.proxy.host }}:{{
                confirmDelete?.proxy.port
            }}) will be removed.
        </p>
        <p
            v-if="deleteError"
            role="alert"
            class="mt-3 mb-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ deleteError }}
        </p>
        <template #footer>
            <Btn tone="ghost" @click="confirmDelete = null">Cancel</Btn>
            <Btn tone="danger" :loading="deleting" @click="remove">Delete proxy</Btn>
        </template>
    </Modal>
</template>
