<script setup lang="ts">
import { computed, ref, watch } from "vue";

import Btn from "@/components/Btn.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import SelectInput from "@/components/SelectInput.vue";
import TextInput from "@/components/TextInput.vue";

import { type DestChoice, EXAMPLE, countEntries, destToAction } from "@/modules/importing";
import { ApiError, api } from "@/modules/transport";
import type { ProxyStatus } from "@/modules/types";

defineProps<{
    proxies: ProxyStatus[];
    /** Virtual profiles rules can point at. */
    destinations: { id: string; name: string }[];
}>();
const open = defineModel<boolean>({ required: true });
const emit = defineEmits<{ imported: [count: number] }>();

const text = ref("");
const dest = ref<DestChoice>("direct");
const group = ref("");
const busy = ref<"" | "check" | "add">("");
const error = ref("");
const checked = ref<number | null>(null);

const entries = computed(() => countEntries(text.value));

watch(open, (v) => {
    if (!v) return;
    text.value = "";
    group.value = "";
    error.value = "";
    checked.value = null;
});
// a change after a successful check means the check no longer describes what will be added
watch([text, dest], () => (checked.value = null));

async function run(dryRun: boolean) {
    busy.value = dryRun ? "check" : "add";
    error.value = "";
    try {
        const r = await api<{ added: number }>("POST", "/rules/import", {
            text: text.value,
            default: destToAction(dest.value),
            group: group.value.trim() || undefined,
            dry_run: dryRun,
        });
        if (dryRun) checked.value = r.added;
        else {
            emit("imported", r.added);
            open.value = false;
        }
    } catch (e) {
        checked.value = null;
        error.value = e instanceof ApiError ? e.message : "Could not import the list";
    } finally {
        busy.value = "";
    }
}
</script>

<template>
    <Modal v-model="open" title="Add a list of rules" wide>
        <div class="flex flex-col gap-3">
            <Field
                label="Paste the list"
                for="imp-text"
                hint="One domain, address or range per line. Each line becomes one rule."
            >
                <textarea
                    id="imp-text"
                    v-model="text"
                    rows="10"
                    spellcheck="false"
                    :placeholder="EXAMPLE"
                    class="w-full resize-y rounded-[7px] border border-line-strong bg-card p-2 font-mono text-[13px] text-ink"
                />
            </Field>
            <div class="flex flex-wrap items-end gap-3">
                <Field label="Send them" for="imp-dest">
                    <SelectInput
                        id="imp-dest"
                        v-model="dest"
                        :options="[
                            { value: 'direct', label: 'Directly' },
                            { value: 'block', label: 'Block' },
                            ...proxies.map((p) => ({
                                value: `proxy:${p.proxy.id}` as DestChoice,
                                label: `Through ${p.proxy.name}`,
                            })),
                            ...destinations.map((d) => ({
                                value: `profile:${d.id}` as DestChoice,
                                label: `To ${d.name} (virtual profile)`,
                            })),
                            { value: '', label: 'As each line says' },
                        ]"
                    />
                </Field>
                <Field label="Group name (optional)" for="imp-group">
                    <TextInput id="imp-group" v-model="group" placeholder="iran-sites" />
                </Field>
            </div>
            <p v-if="checked !== null" class="m-0 text-xs text-direct" role="status">
                The list is valid: {{ checked }} rule{{ checked === 1 ? "" : "s" }} will be added.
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
            <Btn tone="ghost" @click="open = false">Cancel</Btn>
            <Btn :loading="busy === 'check'" :disabled="!entries" @click="run(true)">Check</Btn>
            <Btn tone="primary" :loading="busy === 'add'" :disabled="!entries" @click="run(false)"
                >Add {{ entries || "" }} rule{{ entries === 1 ? "" : "s" }}</Btn
            >
        </template>
    </Modal>
</template>
