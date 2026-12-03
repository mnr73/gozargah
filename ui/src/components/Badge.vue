<script setup lang="ts">
withDefaults(
    defineProps<{
        tone?: "neutral" | "proxy" | "direct" | "block" | "warn" | "accent";
        dot?: boolean;
        mono?: boolean;
    }>(),
    { tone: "neutral" },
);

const tones = {
    neutral: "bg-raised text-soft",
    proxy: "bg-proxy-bg text-proxy",
    direct: "bg-direct-bg text-direct",
    block: "bg-[rgba(255,107,107,0.12)] text-block",
    warn: "bg-warn-bg text-warn",
    accent: "bg-accent-soft text-accent",
};
</script>

<template>
    <span
        class="inline-flex items-center gap-1.5 rounded-[5px] px-2 py-0.5 text-xs font-semibold"
        :class="[tones[tone], mono && 'font-mono']"
    >
        <span v-if="dot" class="size-1.5 rounded-full bg-current" />
        <slot />
    </span>
</template>
