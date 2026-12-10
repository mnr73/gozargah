<script setup lang="ts">
import { computed, ref, watch } from "vue";

import Btn from "@/components/Btn.vue";
import Modal from "@/components/Modal.vue";

import { IconCheck, IconCopy } from "@/icons";
import { plural } from "@/modules/format";
import { type Bundle, fileNameFor } from "@/modules/profileFile";
import { ApiError, api } from "@/modules/transport";

const props = defineProps<{ profile: { id: string; name: string } | null }>();
const open = defineModel<boolean>({ required: true });

const text = ref("");
const bundle = ref<Bundle | null>(null);
const error = ref("");
const copied = ref(false);
const loading = ref(false);

watch(open, async (v) => {
    if (!v || !props.profile) return;
    text.value = "";
    bundle.value = null;
    error.value = "";
    copied.value = false;
    loading.value = true;
    try {
        const b = await api<Bundle>("GET", `/profiles/${props.profile.id}/export`);
        bundle.value = b;
        text.value = JSON.stringify(b, null, 2) + "\n";
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not export the profile";
    } finally {
        loading.value = false;
    }
});

const rules = computed(() => bundle.value?.profile.rules.length ?? 0);
const proxies = computed(() => bundle.value?.proxies ?? []);
const others = computed(() => bundle.value?.depends_on ?? []);

async function copy() {
    try {
        await navigator.clipboard.writeText(text.value);
        copied.value = true;
        setTimeout(() => (copied.value = false), 2500);
    } catch {
        error.value = "The clipboard is not available here. Select the text below and copy it.";
    }
}

/** A normal browser download. */
function save() {
    const url = URL.createObjectURL(new Blob([text.value], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = fileNameFor(props.profile?.name ?? "profile");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>

<template>
    <Modal v-model="open" :title="`Export ${profile?.name ?? ''}`" wide>
        <div class="flex flex-col gap-3">
            <p class="m-0 text-xs text-soft">
                A file you can take to another computer. Proxies and profiles are written by
                <b class="text-ink">name</b>, not by the hidden code the program gives each one, so
                it works on any computer.
            </p>
            <ul v-if="bundle" class="m-0 flex list-disc flex-col gap-1 ps-4 text-xs text-soft">
                <li>
                    <b class="text-ink">{{ plural(rules, "rule") }}</b> of “{{
                        bundle.profile.name
                    }}”, in the same order
                </li>
                <li v-if="proxies.length">
                    Uses {{ plural(proxies.length, "proxy", "proxies") }}:
                    {{ proxies.map((p) => p.name).join(", ") }}. Their host name and port are saved,
                    nothing else.
                </li>
                <li v-if="others.length">
                    Also includes {{ others.map((p) => p.name).join(", ") }}, which the rules point
                    to
                </li>
                <li class="text-direct">Proxy passwords are never included.</li>
            </ul>
            <textarea
                :value="text"
                readonly
                rows="12"
                spellcheck="false"
                aria-label="The exported profile"
                class="w-full resize-y rounded-[7px] border border-line-strong bg-card p-2 font-mono text-[12px] text-ink"
                @focus="($event.target as HTMLTextAreaElement).select()"
            />
            <p
                v-if="error"
                role="alert"
                class="m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
            >
                {{ error }}
            </p>
        </div>
        <template #footer>
            <Btn tone="ghost" @click="open = false">Close</Btn>
            <Btn :icon="copied ? IconCheck : IconCopy" :disabled="!text" @click="copy">{{
                copied ? "Copied" : "Copy"
            }}</Btn>
            <Btn tone="primary" :loading="loading" :disabled="!text" @click="save"
                >Save as a file</Btn
            >
        </template>
    </Modal>
</template>
