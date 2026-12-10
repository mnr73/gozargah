<script setup lang="ts">
import { computed } from "vue";

import Badge from "@/components/Badge.vue";

import { actionText } from "@/modules/names";
import type { Action } from "@/modules/types";
import { useLiveStore } from "@/stores/live";

const props = defineProps<{ action: Action; label?: string }>();
const live = useLiveStore();

const tone = computed(() =>
    props.action.type === "proxy" || props.action.type === "profile"
        ? "proxy"
        : props.action.type === "direct"
          ? "direct"
          : "block",
);
// a name, never an id: pages may pass their own wording, everything else gets it from the shared lookup
const text = computed(() => props.label ?? actionText(live.lookup, props.action));
</script>

<template>
    <Badge :tone="tone" dot>{{ text }}</Badge>
</template>
