<script setup lang="ts">
import { onMounted } from "vue";

import { useRoute, useRouter } from "vue-router";

import SignIn from "@/pages/SignIn.vue";
import { useSessionStore } from "@/stores/session";

const router = useRouter();
const route = useRoute();
const session = useSessionStore();
onMounted(() => session.refresh().catch(() => {}));
</script>

<template>
    <p
        v-if="route.query.changed"
        role="status"
        class="mx-auto mt-6 max-w-sm text-center text-xs text-direct"
    >
        Your password was changed and every session was signed out. Sign in with the new one.
    </p>
    <SignIn @done="router.push('/')" />
</template>
