<script setup lang="ts">
/**
 * A collapsible "what is this for?" block. Collapsed by default so the page stays calm; the title says what it explains.
 * The body is a slot, so each page writes its own text (and can use lists and <code>).
 */
import { ref } from "vue";

import { IconInfo } from "@/icons";

defineProps<{ title: string }>();
const open = ref(false);
</script>

<template>
    <div class="rounded-[10px] border border-line bg-card">
        <button
            type="button"
            class="flex min-h-11 w-full cursor-pointer items-center gap-2 bg-transparent px-4 py-2 text-start text-sm font-semibold text-ink"
            :aria-expanded="open"
            @click="open = !open"
        >
            <IconInfo class="size-4 shrink-0 text-accent" />
            <span class="flex-1">{{ title }}</span>
            <span class="text-xs font-normal text-muted">{{ open ? "Hide" : "Show" }}</span>
        </button>
        <div v-if="open" class="border-t border-line px-4 py-3">
            <div class="flex max-w-[68ch] flex-col gap-3 text-xs leading-relaxed text-soft">
                <slot />
            </div>
        </div>
    </div>
</template>
