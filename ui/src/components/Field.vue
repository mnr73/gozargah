<script setup lang="ts">
defineProps<{ label: string; hint?: string; error?: string; for?: string }>();
</script>

<template>
    <div class="flex flex-col gap-1.5">
        <label :for="$props.for" class="text-xs font-semibold text-soft">{{ label }}</label>
        <slot />
        <span v-if="error" class="text-xs text-block" role="alert">{{ error }}</span>
        <span v-else-if="hint" class="text-xs text-muted">{{ hint }}</span>
    </div>
</template>
