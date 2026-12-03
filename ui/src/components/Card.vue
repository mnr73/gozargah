<script setup lang="ts">
withDefaults(
    defineProps<{ as?: string; tone?: "default" | "warn"; row?: boolean; flush?: boolean }>(),
    {
        as: "section",
        tone: "default",
    },
);
</script>

<template>
    <component
        :is="as"
        class="flex gap-3 rounded-[10px] border bg-card"
        :class="[
            tone === 'warn' ? 'border-warn-line' : 'border-line',
            row ? 'flex-row' : 'flex-col',
            flush ? '' : 'p-4',
        ]"
    >
        <slot />
    </component>
</template>
