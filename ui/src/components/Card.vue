<script setup lang="ts">
withDefaults(defineProps<{ as?: string; tone?: "default" | "warn" }>(), {
    as: "section",
    tone: "default",
});
</script>

<template>
    <component
        :is="as"
        class="flex flex-col gap-3 rounded-[10px] border bg-card p-4"
        :class="tone === 'warn' ? 'border-warn-line' : 'border-line'"
    >
        <slot />
    </component>
</template>
