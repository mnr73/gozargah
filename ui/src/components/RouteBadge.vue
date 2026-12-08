<script setup lang="ts">
import { computed } from "vue";

import Badge from "@/components/Badge.vue";

import type { Action } from "@/modules/types";

const props = defineProps<{ action: Action; label?: string }>();

const tone = computed(() =>
    props.action.type === "proxy" || props.action.type === "profile"
        ? "proxy"
        : props.action.type === "direct"
          ? "direct"
          : "block",
);
const text = computed(
    () =>
        props.label ??
        (props.action.type === "proxy"
            ? `Via ${props.action.proxy_id}`
            : props.action.type === "profile"
              ? `To ${props.action.profile_id}`
              : props.action.type === "direct"
                ? "Direct"
                : "Blocked"),
);
</script>

<template>
    <Badge :tone="tone" dot>{{ text }}</Badge>
</template>
