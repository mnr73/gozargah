<script setup lang="ts">
import { computed, ref } from "vue";

import Btn from "@/components/Btn.vue";
import Field from "@/components/Field.vue";
import TextInput from "@/components/TextInput.vue";

import { IconLock, IconSecurity } from "@/icons";
import { useSessionStore } from "@/stores/session";

const session = useSessionStore();
const password = ref("");
const totp = ref("");
const emit = defineEmits<{ done: [] }>();

const needsTotp = computed(() => session.info?.totp_enabled ?? false);
const setupRequired = computed(() => session.info !== null && !session.info.password_set);

async function submit() {
    if (await session.login(password.value, totp.value)) {
        password.value = "";
        totp.value = "";
        emit("done");
    }
}
</script>

<template>
    <div class="grid min-h-screen place-items-center p-4">
        <form
            class="flex w-full max-w-[380px] flex-col gap-4 rounded-xl border border-line bg-card p-6"
            @submit.prevent="submit"
        >
            <div class="flex items-center gap-3">
                <div
                    class="grid size-10 place-items-center rounded-[10px] bg-accent text-accent-ink"
                >
                    <IconSecurity class="size-5" />
                </div>
                <div>
                    <h1 class="m-0 text-lg font-bold">Gozargah</h1>
                    <div class="text-xs text-muted">Sign in to this server</div>
                </div>
            </div>

            <div
                v-if="setupRequired"
                role="alert"
                class="rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn"
            >
                No password is set yet. On the machine that runs Gozargah, run
                <code class="font-mono text-ink">gzg auth set-password</code>, then come back.
            </div>

            <Field label="Password" for="pw" :error="session.loginError">
                <TextInput
                    id="pw"
                    v-model="password"
                    type="password"
                    :icon="IconLock"
                    autocomplete="current-password"
                />
            </Field>
            <Field
                v-if="needsTotp"
                label="Authenticator code"
                for="totp"
                hint="6 digits from your authenticator app"
            >
                <TextInput
                    id="totp"
                    v-model="totp"
                    mono
                    autocomplete="one-time-code"
                    placeholder="123456"
                />
            </Field>
            <div v-if="session.retryAfter" class="text-xs text-warn" role="status">
                Too many attempts. Try again in {{ session.retryAfter }} s.
            </div>

            <Btn
                type="submit"
                tone="primary"
                :loading="session.busy"
                :disabled="setupRequired || !password"
                class="h-9"
            >
                Sign in
            </Btn>
        </form>
    </div>
</template>
