<script setup lang="ts">
defineProps<{ title: string }>();
</script>

<template>
    <header class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-3.5">
        <h1 class="m-0 text-lg font-[650] tracking-tight">{{ title }}</h1>
        <slot name="meta" />
        <div class="ms-auto flex flex-wrap items-center gap-2.5"><slot /></div>
    </header>
</template>
