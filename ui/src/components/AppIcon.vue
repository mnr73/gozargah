<script setup lang="ts">
import { computed } from "vue";

import { initials } from "@/modules/format";

const props = defineProps<{ name: string; size?: "sm" | "lg" }>();
const text = computed(() => initials(props.name));
</script>

<template>
    <span
        class="grid shrink-0 place-items-center bg-[#2a2f34] font-bold text-[#cfd6dc]"
        :class="
            size === 'lg' ? 'size-10 rounded-[9px] text-sm' : 'size-[26px] rounded-md text-[10px]'
        "
        aria-hidden="true"
        >{{ text }}</span
    >
</template>
