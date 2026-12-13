<script setup lang="ts">
import { onMounted, ref } from "vue";

import { useClipboard } from "@vueuse/core";

import Btn from "@/components/Btn.vue";

import { IconCheck, IconCopy, IconOffline } from "@/icons";
import { serviceCheck, startService } from "@/modules/desktop";
import { useLiveStore } from "@/stores/live";

const live = useLiveStore();
const busy = ref(false);
const error = ref("");
const installed = ref<boolean | null>(null); // null while we ask
const { copy, copied } = useClipboard({ copiedDuring: 2000 });

/** What the button runs, written out for desktops that cannot show a password window. */
const START_COMMAND = "sudo systemctl enable --now gozargahd";

onMounted(async () => {
    installed.value =
        (await serviceCheck().catch(() => ({ state: "installed" as const }))).state === "installed";
});

async function start() {
    busy.value = true;
    error.value = "";
    try {
        await startService();
        live.stop();
        await live.start(); // the shell keeps retrying by itself; this makes the page react at once
    } catch (e) {
        error.value = String(e);
    } finally {
        busy.value = false;
    }
}
</script>

<template>
    <div class="grid flex-1 place-items-center p-6">
        <div
            class="flex w-full max-w-[480px] flex-col items-start gap-4 rounded-xl border border-line bg-card p-6"
        >
            <div class="grid size-10 place-items-center rounded-[10px] bg-warn-bg text-warn">
                <IconOffline class="size-5" />
            </div>
            <div>
                <h1 class="m-0 text-lg font-[650]">
                    {{
                        installed === false
                            ? "The Gozargah service is not installed"
                            : "The Gozargah service is not running"
                    }}
                </h1>
                <p class="mt-1.5 mb-0 text-sm text-soft">
                    This window only shows and controls the service. The service is what routes your
                    traffic and protects it from leaks. While it is missing or stopped, nothing is
                    routed by Gozargah.
                </p>
            </div>

            <template v-if="installed === false">
                <p class="m-0 rounded-lg border border-warn-line bg-warn-bg p-3 text-xs text-warn">
                    There is no <code class="font-mono">gozargahd.service</code> on this computer,
                    so there is nothing to start yet. Install the Gozargah package (it adds the
                    service), then open this window again.
                </p>
            </template>
            <template v-else-if="installed === true">
                <Btn tone="primary" :loading="busy" @click="start">Start the service</Btn>
                <p class="m-0 text-xs text-muted">
                    Your desktop will ask for your password. It runs
                    <code class="font-mono">systemctl enable --now gozargahd</code>, so the service
                    also starts at boot.
                </p>
            </template>
            <div v-if="installed === true" class="w-full">
                <p class="mt-0 mb-1.5 text-xs text-muted">
                    No password window on this desktop? Run this in a terminal instead:
                </p>
                <div
                    class="flex items-center gap-2 rounded-lg border border-line bg-page p-2 pl-3"
                    dir="ltr"
                >
                    <code class="min-w-0 flex-1 truncate font-mono text-xs">{{
                        START_COMMAND
                    }}</code>
                    <Btn
                        size="sm"
                        :icon="copied ? IconCheck : IconCopy"
                        @click="copy(START_COMMAND)"
                        >{{ copied ? "Copied" : "Copy" }}</Btn
                    >
                </div>
            </div>
            <p v-if="error" role="alert" class="m-0 text-sm break-words text-block">{{ error }}</p>
        </div>
    </div>
</template>
