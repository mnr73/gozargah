<script setup lang="ts">
defineProps<{ title: string }>();
</script>

<template>
    <header
        class="sticky top-0 z-10 flex bg-page flex-wrap items-center gap-3 border-b border-line px-4 py-3.5 md:px-6"
    >
        <h1 class="m-0 text-lg font-[650] tracking-tight">{{ title }}</h1>
        <slot name="meta" />
        <div class="flex w-full flex-wrap items-center gap-2.5 md:ms-auto md:w-auto"><slot /></div>
    </header>
</template>
