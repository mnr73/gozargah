<script setup lang="ts">
import type { Component } from "vue";

import Dot from "@/components/Dot.vue";
import Spinner from "@/components/Spinner.vue";

withDefaults(
    defineProps<{
        title: string;
        icon: Component;
        tone: "ok" | "warn" | "bad" | "off";
        line: string;
        busy?: boolean;
        disabled?: boolean;
    }>(),
    {},
);
const model = defineModel<boolean>({ required: true });

const frame = {
    ok: "border-direct-line bg-direct-bg",
    warn: "border-warn-line bg-warn-bg",
    bad: "border-block bg-[rgba(255,107,107,0.08)]",
    off: "border-line bg-card",
} as const;
const chip = {
    ok: "bg-direct text-page",
    warn: "bg-warn-solid text-page",
    bad: "bg-block-solid text-page",
    off: "bg-raised text-soft",
} as const;
const toggleOn = {
    ok: "border-direct bg-direct",
    warn: "border-warn-solid bg-warn-solid",
    bad: "border-block-solid bg-block-solid",
    off: "border-accent bg-accent",
} as const;
const dot = { ok: "ok", warn: "warn", bad: "bad", off: "off" } as const;
</script>

<template>
    <div
        class="flex items-start gap-3.5 rounded-xl border p-4 transition-colors"
        :class="frame[tone]"
    >
        <span
            class="grid size-11 shrink-0 place-items-center rounded-[11px] transition-colors"
            :class="chip[tone]"
            aria-hidden="true"
        >
            <component :is="icon" class="size-6" />
        </span>
        <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-x-2 text-[15px] font-[650]">
                {{ title }}
                <slot name="badge" />
            </div>
            <div class="mt-0.5 flex items-center gap-1.5 text-xs text-soft">
                <Dot :tone="dot[tone]" />
                <span>{{ line }}</span>
            </div>
            <slot />
        </div>
        <Spinner v-if="busy" class="mt-3 size-5 shrink-0 text-soft" />
        <button
            type="button"
            role="switch"
            :aria-checked="model"
            :aria-label="title"
            :disabled="disabled || busy"
            class="relative mt-2 h-7 w-12 shrink-0 rounded-full border transition-colors disabled:opacity-50"
            :class="model ? toggleOn[tone] : 'border-muted bg-page'"
            @click="model = !model"
        >
            <span
                class="absolute top-0.5 size-5 rounded-full shadow transition-all"
                :class="model ? 'start-[22px] bg-page' : 'start-0.5 bg-soft'"
            />
        </button>
    </div>
</template>
