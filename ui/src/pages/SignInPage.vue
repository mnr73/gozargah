<script setup lang="ts">
import { onMounted } from "vue";

import { useRouter } from "vue-router";

import SignIn from "@/pages/SignIn.vue";
import { useSessionStore } from "@/stores/session";

const router = useRouter();
const session = useSessionStore();
onMounted(() => session.refresh().catch(() => {}));
</script>

<template>
    <SignIn @done="router.push('/')" />
</template>
