<script setup lang="ts">
import { ref, watch } from "vue";

import Btn from "@/components/Btn.vue";
import Field from "@/components/Field.vue";
import Modal from "@/components/Modal.vue";
import Switch from "@/components/Switch.vue";

import { type DnsImportResult, IMPORT_EXAMPLE } from "@/modules/dnsservers";
import { ApiError, api } from "@/modules/transport";

const open = defineModel<boolean>({ required: true });
const emit = defineEmits<{ imported: [] }>();

const text = ref("");
const replace = ref(false);
const busy = ref<"" | "check" | "add">("");
const error = ref("");
const checked = ref<DnsImportResult | null>(null);

watch(open, (v) => {
    if (!v) return;
    text.value = "";
    replace.value = false;
    error.value = "";
    checked.value = null;
});
// a change after a check means the check no longer describes what will be added
watch([text, replace], () => (checked.value = null));

async function pickFile(e: Event) {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (f) text.value = await f.text();
}

async function run(dryRun: boolean) {
    busy.value = dryRun ? "check" : "add";
    error.value = "";
    try {
        const r = await api<DnsImportResult>("POST", "/dns/import", {
            text: text.value,
            replace: replace.value,
            dry_run: dryRun,
        });
        if (dryRun) checked.value = r;
        else {
            emit("imported");
            open.value = false;
        }
    } catch (e) {
        checked.value = null;
        error.value = e instanceof ApiError ? e.message : "Could not read the file";
    } finally {
        busy.value = "";
    }
}
</script>

<template>
    <Modal v-model="open" title="Import from a dnsmasq file" wide>
        <div class="flex flex-col gap-3">
            <Field
                label="Paste the file, or choose it"
                for="impdns-text"
                hint="Only address= and server= lines are used. Every other line is listed back, so nothing is dropped without you seeing it."
            >
                <textarea
                    id="impdns-text"
                    v-model="text"
                    rows="10"
                    spellcheck="false"
                    dir="ltr"
                    :placeholder="IMPORT_EXAMPLE"
                    class="w-full resize-y rounded-[7px] border border-line-strong bg-card p-2 font-mono text-[13px] text-ink"
                />
            </Field>
            <input
                type="file"
                aria-label="Choose a file"
                class="text-xs text-soft"
                @change="pickFile"
            />
            <div class="flex items-start gap-3">
                <Switch v-model="replace" label="Replace what is there" class="mt-0.5" />
                <div>
                    <div class="text-sm font-semibold">Replace what is there</div>
                    <div class="text-xs text-muted">
                        {{
                            replace
                                ? "On: your current servers, records and server rules are removed first."
                                : "Off: the file's entries are added. A name that is already listed takes the file's answer."
                        }}
                    </div>
                </div>
            </div>

            <div v-if="checked" class="flex flex-col gap-1.5 text-xs" role="status">
                <p class="m-0 text-direct">
                    The file is valid: {{ checked.upstreams }} server{{
                        checked.upstreams === 1 ? "" : "s"
                    }}, {{ checked.records }} record{{ checked.records === 1 ? "" : "s" }},
                    {{ checked.server_rules }} server rule{{
                        checked.server_rules === 1 ? "" : "s"
                    }}
                    will be added.
                </p>
                <template v-if="checked.skipped.length">
                    <p class="m-0 text-warn">
                        {{ checked.skipped.length }} line{{
                            checked.skipped.length === 1 ? " is" : "s are"
                        }}
                        not used by Gozargah:
                    </p>
                    <ul
                        class="m-0 flex max-h-40 list-none flex-col gap-1 overflow-auto p-0"
                        dir="ltr"
                    >
                        <li v-for="k in checked.skipped" :key="k.line" class="font-mono text-muted">
                            line {{ k.line }}: {{ k.text }}
                            <span class="font-sans text-soft">({{ k.reason }})</span>
                        </li>
                    </ul>
                </template>
            </div>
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
            <Btn
                :loading="busy === 'check'"
                :disabled="!text.trim() || busy !== ''"
                @click="run(true)"
                >Check</Btn
            >
            <Btn
                tone="primary"
                :loading="busy === 'add'"
                :disabled="!text.trim() || busy !== ''"
                @click="run(false)"
                >{{ replace ? "Replace" : "Add" }}</Btn
            >
        </template>
    </Modal>
</template>
