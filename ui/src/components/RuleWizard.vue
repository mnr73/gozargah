<script setup lang="ts">
import { computed, ref, watch } from "vue";

import Btn from "@/components/Btn.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import SelectInput from "@/components/SelectInput.vue";
import TextInput from "@/components/TextInput.vue";

import { IconAdd, IconClose } from "@/icons";
import {
    type DraftMatcher,
    KINDS,
    type MatchKind,
    buildMatcher,
    describeAction,
    describeMatchers,
    matcherError,
    toDraft,
} from "@/modules/rules";
import { ApiError, api } from "@/modules/transport";
import type { Action, Matcher, ProxyStatus, Rule } from "@/modules/types";

const props = defineProps<{
    proxies: ProxyStatus[];
    /** Virtual profiles: named destinations shared by many rules. */
    destinations?: { id: string; name: string }[];
    rule?: Rule | null;
    seed?: Matcher[];
}>();
const open = defineModel<boolean>({ required: true });
const emit = defineEmits<{ saved: [id: string] }>();

type ActionKind = "proxy" | "direct" | "block" | "profile";
const step = ref(1);
const drafts = ref<DraftMatcher[]>([]);
const actionKind = ref<ActionKind>("proxy");
const proxyId = ref("");
const profileId = ref("");
const note = ref("");
const enabled = ref(true);
const saving = ref(false);
const error = ref("");
const touched = ref(false);
const rawOnly = ref(false);

const editing = computed(() => !!props.rule);

watch(open, (v) => {
    if (!v) return;
    step.value = 1;
    error.value = "";
    touched.value = false;
    const r = props.rule;
    if (r) {
        const list = r.matchers.map(toDraft);
        rawOnly.value = list.some((d) => d === null); // a matcher this form cannot edit: keep the rule's own list
        drafts.value = list.filter((d): d is DraftMatcher => d !== null);
        actionKind.value = r.action.type;
        proxyId.value =
            r.action.type === "proxy" ? r.action.proxy_id : (props.proxies[0]?.proxy.id ?? "");
        profileId.value =
            r.action.type === "profile" ? r.action.profile_id : (props.destinations?.[0]?.id ?? "");
        note.value = r.note ?? "";
        enabled.value = r.enabled;
    } else {
        rawOnly.value = false;
        drafts.value = (props.seed ?? []).map(toDraft).filter((d): d is DraftMatcher => d !== null);
        if (!drafts.value.length) drafts.value = [{ kind: "app_name", value: "" }];
        actionKind.value = props.proxies.length ? "proxy" : "direct";
        proxyId.value = props.proxies[0]?.proxy.id ?? "";
        profileId.value = props.destinations?.[0]?.id ?? "";
        note.value = "";
        enabled.value = true;
    }
});

const kindOptions = KINDS.map((k) => ({ value: k.kind, label: k.label }));
const kindInfo = (k: MatchKind) => KINDS.find((x) => x.kind === k)!;
const errors = computed(() => drafts.value.map(matcherError));
const matchOk = computed(() => rawOnly.value || errors.value.every((e) => e === ""));
const action = computed<Action>(() =>
    actionKind.value === "proxy"
        ? { type: "proxy", proxy_id: proxyId.value }
        : actionKind.value === "profile"
          ? { type: "profile", profile_id: profileId.value }
          : { type: actionKind.value },
);
const matchers = computed<Matcher[]>(() => {
    if (rawOnly.value && props.rule) return props.rule.matchers;
    return drafts.value.filter((d, i) => errors.value[i] === "").map(buildMatcher);
});
const proxyName = (id: string) => props.proxies.find((p) => p.proxy.id === id)?.proxy.name ?? id;
const profileName = (id: string) => props.destinations?.find((d) => d.id === id)?.name ?? id;
const summary = computed(
    () =>
        `${describeMatchers(matchers.value)} → ${describeAction(action.value, proxyName, profileName)}`,
);
const actionOk = computed(
    () =>
        (actionKind.value !== "proxy" || !!proxyId.value) &&
        (actionKind.value !== "profile" || !!profileId.value),
);

const actions = computed(() => [
    {
        id: "proxy" as const,
        title: "Send through a proxy",
        text: "Use one of your proxies for this traffic",
        disabled: !props.proxies.length,
    },
    ...(props.destinations?.length
        ? [
              {
                  id: "profile" as const,
                  title: "Send to a virtual profile",
                  text: "A named destination you can switch to another proxy in one click",
                  disabled: false,
              },
          ]
        : []),
    {
        id: "direct" as const,
        title: "Connect directly",
        text: "Skip the proxy and use your normal connection",
    },
    { id: "block" as const, title: "Block", text: "Refuse the connection" },
]);

function next() {
    touched.value = true;
    if (step.value === 1 && !matchOk.value) return;
    if (step.value === 2 && !actionOk.value) return;
    touched.value = false;
    step.value++;
}

async function save() {
    saving.value = true;
    error.value = "";
    try {
        const body = {
            matchers: matchers.value,
            action: action.value,
            note: note.value.trim() || null,
            enabled: enabled.value,
        };
        const r = props.rule
            ? await api<{ id: string }>("PUT", `/rules/${props.rule.id}`, body)
            : await api<{ id: string }>("POST", "/rules", body);
        emit("saved", r.id);
        open.value = false;
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not save the rule";
    } finally {
        saving.value = false;
    }
}
</script>

<template>
    <Modal v-model="open" :title="editing ? `Edit ${rule!.note || 'rule'}` : 'New rule'" wide>
        <div class="mb-4 flex items-center gap-2 text-xs text-muted" aria-label="Progress">
            <span :class="step === 1 ? 'font-semibold text-ink' : ''">1 · Match</span>›
            <span :class="step === 2 ? 'font-semibold text-ink' : ''">2 · Action</span>›
            <span :class="step === 3 ? 'font-semibold text-ink' : ''">3 · Options</span>
        </div>

        <div v-if="step === 1" class="flex flex-col gap-3">
            <div class="text-sm font-semibold">What should this rule match?</div>
            <p
                v-if="rawOnly"
                class="m-0 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn"
            >
                This rule uses a matcher the form cannot edit. Its matchers stay as they are; you
                can still change the action.
            </p>
            <template v-else>
                <div
                    v-for="(d, i) in drafts"
                    :key="i"
                    class="flex flex-col gap-1.5 rounded-lg border border-line bg-raised p-3"
                >
                    <div class="flex items-center gap-2">
                        <SelectInput
                            v-model="d.kind"
                            :options="kindOptions"
                            class="flex-1"
                            @update:model-value="d.value = d.kind === 'protocol' ? 'tcp' : ''"
                        />
                        <button
                            v-if="drafts.length > 1"
                            type="button"
                            aria-label="Remove this condition"
                            class="grid size-8 place-items-center rounded-md text-soft hover:bg-card"
                            @click="drafts.splice(i, 1)"
                        >
                            <IconClose class="size-4" />
                        </button>
                    </div>
                    <SelectInput
                        v-if="d.kind === 'protocol'"
                        v-model="d.value"
                        :options="[
                            { value: 'tcp', label: 'TCP' },
                            { value: 'udp', label: 'UDP' },
                        ]"
                    />
                    <TextInput
                        v-else-if="d.kind !== 'unknown_process'"
                        v-model="d.value"
                        mono
                        :placeholder="kindInfo(d.kind).placeholder"
                        :aria-label="kindInfo(d.kind).label"
                    />
                    <div
                        class="text-xs"
                        :class="touched && errors[i] ? 'text-block' : 'text-muted'"
                        :role="touched && errors[i] ? 'alert' : undefined"
                    >
                        {{ touched && errors[i] ? errors[i] : kindInfo(d.kind).hint }}
                    </div>
                </div>
                <div class="flex items-center gap-3">
                    <Btn
                        :icon="IconAdd"
                        size="sm"
                        @click="drafts.push({ kind: 'domain_suffix', value: '' })"
                        >Add a condition</Btn
                    >
                    <span v-if="drafts.length > 1" class="text-xs text-muted"
                        >All conditions must match.</span
                    >
                </div>
            </template>
        </div>

        <div v-else-if="step === 2" class="flex flex-col gap-3">
            <div class="text-sm font-semibold">What should happen?</div>
            <button
                v-for="a in actions"
                :key="a.id"
                type="button"
                :disabled="a.disabled"
                :aria-pressed="actionKind === a.id"
                class="flex flex-col gap-0.5 rounded-lg border p-3 text-start disabled:opacity-50"
                :class="
                    actionKind === a.id
                        ? 'border-accent bg-accent-soft'
                        : 'border-line-strong bg-raised hover:brightness-110'
                "
                @click="actionKind = a.id"
            >
                <span class="font-semibold">{{ a.title }}</span>
                <span class="text-xs text-soft">{{
                    a.disabled ? "Add a proxy first" : a.text
                }}</span>
            </button>
            <Field v-if="actionKind === 'proxy'" label="Proxy" for="wiz-proxy">
                <SelectInput
                    id="wiz-proxy"
                    v-model="proxyId"
                    :options="
                        proxies.map((p) => ({
                            value: p.proxy.id,
                            label: `${p.proxy.name} · ${p.proxy.host}:${p.proxy.port}`,
                        }))
                    "
                />
            </Field>
            <Field v-if="actionKind === 'profile'" label="Virtual profile" for="wiz-profile">
                <SelectInput
                    id="wiz-profile"
                    v-model="profileId"
                    :options="(destinations ?? []).map((d) => ({ value: d.id, label: d.name }))"
                />
            </Field>
            <p v-if="actionKind === 'proxy'" class="m-0 text-xs text-muted">
                If this proxy is down the traffic is blocked. It is never sent directly.
            </p>
            <p v-else-if="actionKind === 'profile'" class="m-0 text-xs text-muted">
                This rule follows the virtual profile: change where the profile points and every
                rule that uses it moves too.
            </p>
            <p v-else class="m-0 text-xs text-muted">
                No proxy needed for this action. Continue to options.
            </p>
        </div>

        <div v-else class="flex flex-col gap-3">
            <div class="rounded-lg border border-line bg-raised p-3 text-xs">
                <div class="mb-1 text-[11px] font-semibold tracking-wide text-muted uppercase">
                    This rule
                </div>
                <div class="font-mono text-[13px]">{{ summary }}</div>
            </div>
            <Field
                label="Name"
                for="wiz-note"
                hint="Optional. Shown in the list and the Traffic Monitor. Without one the rule is called “Rule 3”, by its place in the list."
            >
                <TextInput id="wiz-note" v-model="note" placeholder="e.g. work VPN only" />
            </Field>
            <label class="flex items-center gap-2 text-xs">
                <input v-model="enabled" type="checkbox" class="size-4 accent-[#3daee9]" /> Rule is
                active
            </label>
            <p v-if="!editing" class="m-0 text-xs text-muted">
                The rule is added at the end of the list. Drag it to change its priority.
            </p>
            <p
                v-if="error"
                role="alert"
                class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
            >
                {{ error }}
            </p>
        </div>

        <template #footer>
            <Btn v-if="step > 1" @click="step--">Back</Btn>
            <span class="flex-1" />
            <Btn tone="ghost" @click="open = false">Cancel</Btn>
            <Btn v-if="step < 3" tone="primary" @click="next">Continue</Btn>
            <Btn v-else tone="primary" :loading="saving" @click="save">{{
                editing ? "Save changes" : "Create rule"
            }}</Btn>
        </template>
    </Modal>
</template>
