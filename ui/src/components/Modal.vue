<script setup lang="ts">
import { nextTick, ref, watch } from "vue";

import { onKeyStroke } from "@vueuse/core";

import { IconClose } from "@/icons";

const props = defineProps<{ title: string; wide?: boolean }>();
const open = defineModel<boolean>({ required: true });
const panel = ref<HTMLElement | null>(null);

onKeyStroke("Escape", () => {
    if (open.value) open.value = false;
});
watch(open, async (v) => {
    if (v) {
        await nextTick();
        panel.value?.focus();
    }
});
</script>

<template>
    <Teleport to="body">
        <div v-if="open" class="fixed inset-0 z-50 grid place-items-center p-4">
            <div class="absolute inset-0 bg-black/60" @click="open = false" />
            <div
                ref="panel"
                role="dialog"
                aria-modal="true"
                :aria-label="props.title"
                tabindex="-1"
                class="relative flex max-h-[90vh] w-full flex-col rounded-xl border border-line-strong bg-card shadow-2xl"
                :class="wide ? 'max-w-[640px]' : 'max-w-[480px]'"
            >
                <header class="flex items-center gap-3 border-b border-line px-5 py-3.5">
                    <h2 class="m-0 flex-1 text-[15px] font-bold">{{ props.title }}</h2>
                    <button
                        type="button"
                        aria-label="Close"
                        class="grid size-7 place-items-center rounded-md text-soft hover:bg-raised"
                        @click="open = false"
                    >
                        <IconClose class="size-4" />
                    </button>
                </header>
                <div class="flex-1 overflow-y-auto p-5"><slot /></div>
                <footer
                    v-if="$slots.footer"
                    class="flex items-center justify-end gap-2 border-t border-line px-5 py-3"
                >
                    <slot name="footer" />
                </footer>
            </div>
        </div>
    </Teleport>
</template>
