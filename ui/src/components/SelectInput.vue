<script setup lang="ts" generic="T extends string | number">
defineProps<{ options: { value: T; label: string; disabled?: boolean }[]; id?: string }>();
const model = defineModel<T>({ required: true });
</script>

<template>
    <select
        :id="id"
        v-model="model"
        class="h-8 rounded-[7px] border border-line-strong bg-card px-2 text-[13px] text-ink"
    >
        <option v-for="o in options" :key="o.value" :value="o.value" :disabled="o.disabled">
            {{ o.label }}
        </option>
    </select>
</template>
