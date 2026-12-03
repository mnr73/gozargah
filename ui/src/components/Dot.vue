<script setup lang="ts">
withDefaults(defineProps<{ tone?: "ok" | "proxy" | "warn" | "bad" | "off"; pulse?: boolean }>(), {
    tone: "ok",
});
const tones = {
    ok: "bg-direct",
    proxy: "bg-proxy",
    warn: "bg-warn-solid",
    bad: "bg-block-solid",
    off: "bg-muted",
};
</script>

<template>
    <span
        class="inline-block size-2 shrink-0 rounded-full"
        :class="[tones[tone], pulse && 'animate-[gzg-pulse_1.4s_ease-in-out_infinite]']"
    />
</template>
