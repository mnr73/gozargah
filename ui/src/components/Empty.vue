<script setup lang="ts">
import type { Component } from "vue";

defineProps<{ title: string; icon?: Component }>();
</script>

<template>
    <div class="flex flex-col items-center gap-2 px-6 py-12 text-center">
        <component :is="icon" v-if="icon" class="size-8 text-muted" />
        <div class="text-sm font-semibold">{{ title }}</div>
        <div class="max-w-[420px] text-xs text-muted"><slot /></div>
        <div class="mt-2"><slot name="action" /></div>
    </div>
</template>
