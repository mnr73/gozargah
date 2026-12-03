<script setup lang="ts">
import { type Component, computed, useAttrs } from "vue";

defineProps<{
    type?: string;
    placeholder?: string;
    mono?: boolean;
    icon?: Component;
    id?: string;
    autocomplete?: string;
    disabled?: boolean;
}>();
defineOptions({ inheritAttrs: false });
const attrs = useAttrs();
// `class` styles the wrapper; everything else (aria-label, name, inputmode, ...) belongs to the real <input>.
const inputAttrs = computed(() =>
    Object.fromEntries(Object.entries(attrs).filter(([k]) => k !== "class" && k !== "style")),
);
const model = defineModel<string | number>({ default: "" });
</script>

<template>
    <label
        :class="$attrs.class as string"
        class="flex h-8 items-center gap-2 rounded-[7px] border border-line-strong bg-card px-2.5 text-muted focus-within:border-accent"
    >
        <component :is="icon" v-if="icon" class="size-4 shrink-0" />
        <input
            :id="id"
            v-model="model"
            :type="type ?? 'text'"
            :placeholder="placeholder"
            :autocomplete="autocomplete"
            :disabled="disabled"
            v-bind="inputAttrs"
            class="min-w-0 flex-1 bg-transparent text-[13px] text-ink outline-none placeholder:text-muted"
            :class="mono && 'font-mono'"
            @keydown.stop
        />
        <slot name="end" />
    </label>
</template>
