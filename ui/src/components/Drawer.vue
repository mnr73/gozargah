<script setup lang="ts">
import { nextTick, ref, watch } from "vue";

import { onKeyStroke } from "@vueuse/core";

import { IconClose } from "@/icons";

const props = defineProps<{ title: string; subtitle?: string }>();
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
        <div v-if="open" class="fixed inset-0 z-40 flex justify-end">
            <div class="absolute inset-0 bg-black/50" @click="open = false" />
            <aside
                ref="panel"
                role="dialog"
                aria-modal="true"
                :aria-label="props.title"
                tabindex="-1"
                class="relative flex h-full w-full max-w-[440px] flex-col border-s border-line bg-sidebar"
            >
                <header class="flex items-start gap-3 border-b border-line px-[18px] py-3.5">
                    <div class="min-w-0 flex-1">
                        <h2 class="m-0 text-[15px] font-bold">{{ props.title }}</h2>
                        <div v-if="props.subtitle" class="text-xs text-muted">
                            {{ props.subtitle }}
                        </div>
                    </div>
                    <slot name="header-end" />
                    <button
                        type="button"
                        aria-label="Close"
                        class="grid size-7 place-items-center rounded-md text-soft hover:bg-raised"
                        @click="open = false"
                    >
                        <IconClose class="size-4" />
                    </button>
                </header>
                <div class="flex-1 overflow-y-auto p-[18px]"><slot /></div>
                <footer v-if="$slots.footer" class="border-t border-line p-3.5">
                    <slot name="footer" />
                </footer>
            </aside>
        </div>
    </Teleport>
</template>
