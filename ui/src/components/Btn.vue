<script setup lang="ts">
import type { Component } from "vue";

import Spinner from "@/components/Spinner.vue";

withDefaults(
    defineProps<{
        tone?: "default" | "primary" | "proxy" | "direct" | "danger" | "ghost";
        size?: "sm" | "md";
        icon?: Component;
        loading?: boolean;
        disabled?: boolean;
        type?: "button" | "submit";
    }>(),
    { tone: "default", size: "md", type: "button" },
);

const tones = {
    default: "bg-card border-line-strong text-ink hover:bg-raised",
    primary: "bg-accent border-accent text-accent-ink font-semibold hover:brightness-110",
    proxy: "bg-proxy-bg border-proxy-line text-proxy font-semibold hover:brightness-125",
    direct: "bg-direct-bg border-direct-line text-direct font-semibold hover:brightness-125",
    danger: "bg-transparent border-line-strong text-block hover:bg-[rgba(255,107,107,0.1)]",
    ghost: "bg-transparent border-transparent text-soft hover:bg-raised",
};
</script>

<template>
    <button
        :type="type"
        :disabled="disabled || loading"
        class="inline-flex items-center justify-center gap-2 rounded-md border text-xs whitespace-nowrap transition-colors disabled:opacity-50"
        :class="[tones[tone], size === 'sm' ? 'h-7 px-2.5' : 'h-8 px-3']"
    >
        <Spinner v-if="loading" class="size-3.5" />
        <component :is="icon" v-else-if="icon" class="size-4" />
        <slot />
    </button>
</template>
