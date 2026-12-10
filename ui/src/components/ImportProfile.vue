<script setup lang="ts">
import { computed, ref, watch } from "vue";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import SelectInput from "@/components/SelectInput.vue";

import { IconCheck, IconWarning } from "@/icons";
import { plural } from "@/modules/format";
import {
    AUTO,
    type Bundle,
    type Report,
    parseBundle,
    planText,
    proxyChoices,
    toMapping,
} from "@/modules/profileFile";
import { ApiError, api } from "@/modules/transport";
import type { ProfileList, ProxyStatus } from "@/modules/types";

const props = defineProps<{ proxies: ProxyStatus[]; profiles: ProfileList["profiles"] }>();
const open = defineModel<boolean>({ required: true });
const emit = defineEmits<{ imported: [report: Report] }>();

const text = ref("");
const bundle = ref<Bundle | null>(null);
const choices = ref<Record<string, string>>({});
const into = ref("");
const plan = ref<Report | null>(null);
const error = ref("");
const busy = ref<"" | "check" | "import">("");

const targets = computed(() => props.profiles.filter((p) => p.kind !== "virtual"));

watch(open, (v) => {
    if (!v) return;
    text.value = "";
    bundle.value = null;
    choices.value = {};
    into.value = "";
    plan.value = null;
    error.value = "";
});

// what is in the box decides what is shown below it; any later change makes an earlier check stale
watch(text, (t) => {
    plan.value = null;
    error.value = "";
    if (!t.trim()) {
        bundle.value = null;
        return;
    }
    try {
        bundle.value = parseBundle(t);
        // every proxy of the file starts on "pick automatically": a select with no value would show nothing
        choices.value = Object.fromEntries((bundle.value.proxies ?? []).map((p) => [p.name, AUTO]));
    } catch (e) {
        bundle.value = null;
        error.value = (e as Error).message;
    }
});
watch([choices, into], () => (plan.value = null), { deep: true });

async function pickFile(e: Event) {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (!f) return;
    text.value = await f.text();
    (e.target as HTMLInputElement).value = "";
}

function body(dryRun: boolean) {
    return {
        bundle: bundle.value,
        mapping: toMapping(choices.value),
        into: into.value || undefined,
        dry_run: dryRun,
    };
}

async function run(dryRun: boolean) {
    if (!bundle.value) return;
    busy.value = dryRun ? "check" : "import";
    error.value = "";
    try {
        const r = await api<Report>("POST", "/profiles/import", body(dryRun));
        if (dryRun) plan.value = r;
        else {
            emit("imported", r);
            open.value = false;
        }
    } catch (e) {
        plan.value = null;
        error.value = e instanceof ApiError ? e.message : "Could not import the profile";
    } finally {
        busy.value = "";
    }
}
</script>

<template>
    <Modal v-model="open" title="Import a profile" wide>
        <div class="flex flex-col gap-3">
            <Field
                label="The profile"
                for="pi-text"
                hint="Paste what “Export” gave you, or choose the file."
            >
                <textarea
                    id="pi-text"
                    v-model="text"
                    rows="6"
                    spellcheck="false"
                    placeholder='{ "format": "gozargah-profile", ... }'
                    class="w-full resize-y rounded-[7px] border border-line-strong bg-card p-2 font-mono text-[12px] text-ink"
                />
            </Field>
            <div>
                <label class="inline-flex cursor-pointer items-center gap-2 text-xs text-soft">
                    <input
                        type="file"
                        accept=".json,application/json"
                        class="text-xs"
                        @change="pickFile"
                    />
                </label>
            </div>

            <template v-if="bundle">
                <div class="rounded-lg border border-line bg-raised p-3 text-xs">
                    <b class="text-ink">{{ bundle.profile.name }}</b> ·
                    {{ plural(bundle.profile.rules.length, "rule") }}
                </div>

                <Field
                    label="Where should the rules go?"
                    for="pi-into"
                    hint="A new profile keeps this one separate. Choosing an existing profile adds the rules after its own."
                >
                    <SelectInput
                        id="pi-into"
                        v-model="into"
                        :options="[
                            { value: '', label: `A new profile called “${bundle.profile.name}”` },
                            ...targets.map((p) => ({ value: p.id, label: `Add to ${p.name}` })),
                        ]"
                    />
                </Field>

                <div v-if="bundle.proxies?.length" class="flex flex-col gap-2">
                    <div class="text-xs font-semibold text-soft">
                        Proxies the rules use. Each one is matched by name and address.
                    </div>
                    <div
                        v-for="f in bundle.proxies"
                        :key="f.name"
                        class="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-line p-2"
                    >
                        <div class="min-w-0 flex-1">
                            <div class="truncate text-sm font-semibold">{{ f.name }}</div>
                            <div class="font-mono text-[11px] text-muted">
                                {{ f.host }}:{{ f.port }}
                            </div>
                        </div>
                        <SelectInput
                            v-model="choices[f.name]"
                            :aria-label="`What to use for ${f.name}`"
                            :options="proxyChoices(proxies, f)"
                            class="max-w-[260px]"
                        />
                        <div
                            v-if="plan?.proxies.find((x) => x.name_in_file === f.name)"
                            class="flex basis-full items-center gap-2 text-xs"
                        >
                            <Badge
                                :tone="
                                    plan!.proxies.find((x) => x.name_in_file === f.name)!.result ===
                                    'create'
                                        ? 'proxy'
                                        : 'direct'
                                "
                                >{{
                                    plan!.proxies.find((x) => x.name_in_file === f.name)!.result ===
                                    "create"
                                        ? "New"
                                        : "Already here"
                                }}</Badge
                            >
                            <span class="text-soft">{{
                                planText(plan!.proxies.find((x) => x.name_in_file === f.name)!)
                            }}</span>
                        </div>
                    </div>
                </div>

                <div
                    v-if="plan"
                    class="flex flex-col gap-1.5 rounded-lg border border-line-strong bg-raised p-3 text-xs"
                    role="status"
                >
                    <div class="flex items-center gap-1.5 font-semibold text-direct">
                        <IconCheck class="size-4" />
                        The file is valid. Press Import to add {{ plural(plan.rules, "rule") }}
                        {{ into ? "to the profile" : "as a new profile" }}.
                    </div>
                    <div v-if="plan.new_profiles.length > 1" class="text-soft">
                        Also adds the profile{{ plan.new_profiles.length > 2 ? "s" : "" }}
                        {{ plan.new_profiles.slice(1).join(", ") }}.
                    </div>
                    <div v-if="plan.reused_profiles.length" class="text-soft">
                        Uses your existing {{ plan.reused_profiles.join(", ") }}.
                    </div>
                    <div
                        v-for="w in plan.warnings"
                        :key="w"
                        class="flex items-start gap-1.5 text-warn"
                    >
                        <IconWarning class="mt-px size-4 shrink-0" /><span>{{ w }}</span>
                    </div>
                </div>
            </template>

            <p
                v-if="error"
                role="alert"
                class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
            >
                {{ error }}
            </p>
        </div>
        <template #footer>
            <Btn tone="ghost" @click="open = false">Cancel</Btn>
            <Btn :loading="busy === 'check'" :disabled="!bundle" @click="run(true)">Check</Btn>
            <Btn tone="primary" :loading="busy === 'import'" :disabled="!bundle" @click="run(false)"
                >Import</Btn
            >
        </template>
    </Modal>
</template>
