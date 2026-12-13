<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import { useClipboard } from "@vueuse/core";

import Badge from "@/components/Badge.vue";
import Btn from "@/components/Btn.vue";
import Card from "@/components/Card.vue";
import Field from "@/components/Field.vue";
import PageHeader from "@/components/PageHeader.vue";
import SelectInput from "@/components/SelectInput.vue";
import Switch from "@/components/Switch.vue";
import TextInput from "@/components/TextInput.vue";

import { IconCopy } from "@/icons";
import { CONTAINER_MODES } from "@/modules/capture";
import { autostartGet, autostartSet } from "@/modules/desktop";
import {
    bypassError,
    codeError,
    groupSecret,
    parseBypass,
    passwordError,
    portError,
} from "@/modules/settings";
import { ApiError, api } from "@/modules/transport";
import { isTauri } from "@/modules/transport-tauri";
import type { ContainerMode, Settings } from "@/modules/types";
import { useLiveStore } from "@/stores/live";
import { useSessionStore } from "@/stores/session";

const live = useLiveStore();
const session = useSessionStore();
const { copy } = useClipboard();
const settings = ref<Settings | null>(null);
const error = ref("");
const note = ref("");

// capture
const port = ref("");
const portTouched = ref(false);
const savingPort = ref(false);
// bypass
const bypassText = ref("");
const savingBypass = ref(false);
// password
const current = ref("");
const next = ref("");
const again = ref("");
const pwTouched = ref(false);
const savingPw = ref(false);
const pwError = ref("");
// totp
const totpInfo = computed(() => session.info);
const enrol = ref<{ secret: string; otpauth_uri: string } | null>(null);
const code = ref("");
const codeTouched = ref(false);
const totpBusy = ref(false);
const totpPassword = ref("");
const totpError = ref("");

const bypassList = computed(() => parseBypass(bypassText.value));
// containers: the mode is a setting; the problem comes from the daemon's own reading of this machine
const containerMode = computed<ContainerMode>({
    get: () => settings.value?.container_mode ?? "tproxy",
    set: (v) => void patch({ container_mode: v }, "Saved."),
});
const containerHelp = computed(
    () => CONTAINER_MODES.find((m) => m.value === containerMode.value)?.help ?? "",
);
const containerProblem = computed(() => live.status?.container_problem ?? null);
const bypassErr = computed(() => bypassError(bypassList.value));
const bypassDirty = computed(
    () => bypassList.value.join("\n") !== (settings.value?.bypass_exes ?? []).join("\n"),
);
const portErr = computed(() => portError(port.value));
const pwErr = computed(() => passwordError(next.value, again.value));
const remote = computed(() => session.info?.transport === "remote");

function fill(s: Settings) {
    settings.value = s;
    port.value = String(s.listen_port);
    bypassText.value = s.bypass_exes.join("\n");
}
async function load() {
    try {
        fill(await api<Settings>("GET", "/settings"));
        await session.refresh().catch(() => {});
    } catch (e) {
        error.value = e instanceof ApiError ? e.message : "Could not load the settings";
    }
}
const desktop = isTauri();
const autostart = ref(false);
async function setAutostart(v: boolean) {
    error.value = "";
    try {
        await autostartSet(v);
        autostart.value = await autostartGet();
    } catch (e) {
        error.value = String(e);
    }
}
onMounted(async () => {
    await load();
    if (desktop) autostart.value = await autostartGet().catch(() => false);
});

async function run<T>(
    fn: () => Promise<T>,
    onError: (m: string) => void,
    fallback: string,
): Promise<T | undefined> {
    try {
        return await fn();
    } catch (e) {
        onError(e instanceof ApiError ? e.message : fallback);
    }
}

async function patch(body: Record<string, unknown>, done: string) {
    error.value = "";
    note.value = "";
    await run(
        async () => {
            await api("PATCH", "/settings", body);
            await Promise.all([load(), live.loadStatus()]);
            note.value = done;
        },
        (m) => (error.value = m),
        "Could not save the setting",
    );
}

async function savePort() {
    portTouched.value = true;
    if (portErr.value) return;
    savingPort.value = true;
    await patch(
        { listen_port: Number(port.value) },
        "Port saved. Capture was re-applied with the new port.",
    );
    savingPort.value = false;
}

async function saveBypass() {
    if (bypassErr.value) return;
    savingBypass.value = true;
    error.value = "";
    await run(
        async () => {
            await api("PUT", "/bypass", { exes: bypassList.value });
            await load();
            note.value = "Bypass list saved.";
        },
        (m) => (error.value = m),
        "Could not save the list",
    );
    savingBypass.value = false;
}

async function changePassword() {
    pwTouched.value = true;
    pwError.value = "";
    if (pwErr.value) return;
    savingPw.value = true;
    const ok = await run(
        async () => {
            await api("POST", "/auth/password", {
                current_password: current.value,
                new_password: next.value,
            });
            return true;
        },
        (m) => (pwError.value = m),
        "Could not change the password",
    );
    savingPw.value = false;
    if (ok) {
        // every session was revoked, this one included: say so and go to the sign-in page
        location.assign("/signin?changed=1"); // a full load: all stores and the open WebSocket belong to the old session
    }
}

async function startEnrol() {
    totpError.value = "";
    totpBusy.value = true;
    enrol.value =
        (await run(
            () => api<{ secret: string; otpauth_uri: string }>("POST", "/auth/totp/enroll"),
            (m) => (totpError.value = m),
            "Could not start",
        )) ?? null;
    totpBusy.value = false;
}
async function confirmTotp() {
    codeTouched.value = true;
    if (codeError(code.value)) return;
    totpBusy.value = true;
    totpError.value = "";
    await run(
        async () => {
            await api("POST", "/auth/totp/confirm", { code: code.value.trim() });
            enrol.value = null;
            code.value = "";
            codeTouched.value = false;
            await session.refresh();
            note.value = "Two-step sign-in is on. Remote sign-in now needs a code.";
        },
        (m) => (totpError.value = m),
        "That code was not accepted",
    );
    totpBusy.value = false;
}
async function disableTotp() {
    totpBusy.value = true;
    totpError.value = "";
    await run(
        async () => {
            await api("POST", "/auth/totp/disable", { current_password: totpPassword.value });
            totpPassword.value = "";
            await session.refresh();
            note.value = "Two-step sign-in is off.";
        },
        (m) => (totpError.value = m),
        "Could not turn it off",
    );
    totpBusy.value = false;
}
</script>

<template>
    <PageHeader title="Settings">
        <template #meta>
            <span class="text-xs text-muted">Gozargah {{ live.status?.version }}</span>
        </template>
    </PageHeader>

    <div
        class="grid items-start gap-4 px-4 md:px-6 py-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr))]"
    >
        <p
            v-if="error"
            role="alert"
            class="col-span-full m-0 rounded-lg border border-line-strong bg-raised p-3 text-xs text-block"
        >
            {{ error }}
        </p>
        <p
            v-if="note"
            role="status"
            class="col-span-full m-0 rounded-lg border border-[#2d6b48] bg-[#183324] p-3 text-xs text-[#bff0d4]"
        >
            {{ note }}
        </p>

        <Card>
            <div class="font-semibold">Capture</div>
            <div class="flex items-start gap-3">
                <Switch
                    :model-value="settings?.lan_bypass ?? false"
                    label="Leave local network traffic alone"
                    class="mt-0.5"
                    @update:model-value="patch({ lan_bypass: $event }, 'Saved.')"
                />
                <div>
                    <div class="text-sm font-semibold">Leave local network traffic alone</div>
                    <div class="text-xs text-muted">
                        Addresses like 192.168.x.x and 10.x.x.x go out directly, so printers and
                        local servers keep working.
                    </div>
                </div>
            </div>
            <div class="flex items-start gap-3">
                <Switch
                    :model-value="settings?.capture_containers ?? false"
                    label="Capture containers (experimental)"
                    class="mt-0.5"
                    @update:model-value="patch({ capture_containers: $event }, 'Saved.')"
                />
                <div>
                    <div class="text-sm font-semibold">Capture containers (experimental)</div>
                    <div class="text-xs text-muted">
                        Also route the traffic of Docker and Podman containers through your rules.
                        Traffic between containers, to this machine and to the local network is left
                        alone. While capture is on, a container's traffic to the internet is cut off
                        instead of going out directly if Gozargah stops. IPv6 of containers is not
                        covered.
                    </div>
                </div>
            </div>
            <Field
                label="How containers are captured"
                for="st-ct-mode"
                hint="Only matters while Capture containers is on"
            >
                <SelectInput id="st-ct-mode" v-model="containerMode" :options="CONTAINER_MODES" />
                <p class="m-0 mt-2 max-w-[68ch] text-xs leading-relaxed text-soft">
                    {{ containerHelp }}
                </p>
            </Field>
            <div
                v-if="containerProblem"
                role="alert"
                class="flex flex-col gap-2 rounded-[10px] border border-block bg-[rgba(255,107,107,0.08)] p-3 text-xs leading-relaxed"
            >
                <div class="font-semibold text-block">Containers are not being captured</div>
                <p class="m-0 max-w-[68ch]">{{ containerProblem }}</p>
                <div>
                    <Btn @click="containerMode = 'redirect'">Switch to TCP only</Btn>
                </div>
            </div>
            <Field
                label="Local port"
                for="st-port"
                hint="The port Gozargah listens on for redirected traffic"
                :error="portTouched ? portErr : undefined"
            >
                <div class="flex gap-2">
                    <TextInput id="st-port" v-model="port" mono class="w-32" />
                    <Btn
                        :loading="savingPort"
                        :disabled="port === String(settings?.listen_port)"
                        @click="savePort"
                        >Save port</Btn
                    >
                </div>
            </Field>
        </Card>

        <Card v-if="desktop">
            <div class="font-semibold">This computer</div>
            <div class="flex items-start gap-3">
                <Switch
                    :model-value="autostart"
                    label="Open Gozargah at login"
                    class="mt-0.5"
                    @update:model-value="setAutostart"
                />
                <div>
                    <div class="text-sm font-semibold">Open Gozargah at login</div>
                    <div class="text-xs text-muted">
                        Starts in the tray without a window. Closing the window never stops the
                        service.
                    </div>
                </div>
            </div>
        </Card>

        <Card>
            <div class="font-semibold">Programs that are never captured</div>
            <p class="m-0 text-xs text-soft">
                The program that runs your proxy (v2rayN, sing-box, xray) must be on this list. If
                its own traffic were captured it would loop back into itself. One path per line;
                <code class="font-mono">*</code> matches anything, for example
                <code class="font-mono">*/sing-box</code>.
            </p>
            <textarea
                v-model="bypassText"
                aria-label="Programs that are never captured"
                rows="5"
                spellcheck="false"
                class="w-full rounded-[7px] border border-line-strong bg-card p-2.5 font-mono text-[13px] text-ink outline-none focus:border-accent"
            />
            <p v-if="bypassErr" role="alert" class="m-0 text-xs text-block">{{ bypassErr }}</p>
            <div>
                <Btn
                    :loading="savingBypass"
                    :disabled="!bypassDirty || !!bypassErr"
                    @click="saveBypass"
                    >Save list</Btn
                >
            </div>
        </Card>

        <Card>
            <div class="font-semibold">Password</div>
            <p class="m-0 text-xs text-soft">
                Changing it signs you out everywhere, on every device, straight away.
            </p>
            <form class="flex flex-col gap-3" novalidate @submit.prevent="changePassword">
                <Field label="Current password" for="st-cur"
                    ><TextInput
                        id="st-cur"
                        v-model="current"
                        type="password"
                        autocomplete="current-password"
                /></Field>
                <Field label="New password" for="st-new" :error="pwTouched ? pwErr : undefined"
                    ><TextInput
                        id="st-new"
                        v-model="next"
                        type="password"
                        autocomplete="new-password"
                /></Field>
                <Field label="New password again" for="st-again"
                    ><TextInput
                        id="st-again"
                        v-model="again"
                        type="password"
                        autocomplete="new-password"
                /></Field>
                <p v-if="pwError" role="alert" class="m-0 text-xs text-block">{{ pwError }}</p>
                <div>
                    <Btn type="submit" tone="primary" :loading="savingPw">Change password</Btn>
                </div>
            </form>
        </Card>

        <Card>
            <div class="flex items-center gap-2">
                <div class="font-semibold">Two-step sign-in</div>
                <Badge :tone="totpInfo?.totp_enabled ? 'direct' : 'neutral'">{{
                    totpInfo?.totp_enabled ? "On" : "Off"
                }}</Badge>
            </div>
            <p class="m-0 text-xs text-soft">
                A code from an authenticator app, asked on top of the password. It is
                <b class="text-ink">required</b> for sign-in from another machine once it is on.
                Sign-in on this machine only needs the password when the daemon is reached over its
                local socket.
            </p>
            <template v-if="!totpInfo?.totp_enabled && !enrol">
                <div>
                    <Btn :loading="totpBusy" @click="startEnrol">Set up an authenticator</Btn>
                </div>
            </template>
            <template v-if="enrol">
                <div
                    class="flex flex-col gap-2 rounded-lg border border-line bg-raised p-3 text-xs"
                >
                    <div>1. In your authenticator app add an account by typing this key:</div>
                    <div class="font-mono text-sm tracking-wider text-ink select-all">
                        {{ groupSecret(enrol.secret) }}
                    </div>
                    <div class="flex gap-2">
                        <Btn size="sm" :icon="IconCopy" @click="copy(enrol.secret)">Copy key</Btn>
                        <Btn size="sm" :icon="IconCopy" @click="copy(enrol.otpauth_uri)"
                            >Copy otpauth link</Btn
                        >
                    </div>
                    <div class="mt-1">
                        2. Type the 6-digit code it shows. Until you do, nothing changes.
                    </div>
                </div>
                <Field
                    label="Code"
                    for="st-code"
                    :error="codeTouched ? codeError(code) : undefined"
                >
                    <div class="flex gap-2">
                        <TextInput
                            id="st-code"
                            v-model="code"
                            mono
                            class="w-32"
                            autocomplete="one-time-code"
                        />
                        <Btn tone="primary" :loading="totpBusy" @click="confirmTotp">Turn on</Btn>
                        <Btn tone="ghost" @click="enrol = null">Cancel</Btn>
                    </div>
                </Field>
            </template>
            <template v-if="totpInfo?.totp_enabled">
                <Field label="Current password" for="st-tpw" hint="Needed to turn it off">
                    <div class="flex gap-2">
                        <TextInput
                            id="st-tpw"
                            v-model="totpPassword"
                            type="password"
                            autocomplete="current-password"
                            class="flex-1"
                        />
                        <Btn
                            tone="danger"
                            :loading="totpBusy"
                            :disabled="!totpPassword"
                            @click="disableTotp"
                            >Turn off</Btn
                        >
                    </div>
                </Field>
            </template>
            <p v-if="totpError" role="alert" class="m-0 text-xs text-block">{{ totpError }}</p>
            <p v-if="remote" class="m-0 text-xs text-warn">
                You are connected from another machine, so turning this off needs your password.
            </p>
        </Card>
    </div>
</template>
