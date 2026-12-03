/**
 * Who is talking to the daemon and how healthy the connection is. The shell shows `connection` as a banner:
 *   connected | reconnecting | offline | auth_expired
 */
import { ref } from "vue";

import { defineStore } from "pinia";

import { ApiError, api } from "@/modules/transport";
import type { AuthInfo } from "@/modules/types";

export type Connection = "connecting" | "connected" | "reconnecting" | "offline" | "auth_expired";

export const useSessionStore = defineStore("session", () => {
    const info = ref<AuthInfo | null>(null);
    const connection = ref<Connection>("connecting");
    const loginError = ref("");
    const retryAfter = ref(0);
    const busy = ref(false);

    async function refresh() {
        try {
            info.value = await api<AuthInfo>("GET", "/auth/info");
            if (connection.value === "offline" || connection.value === "connecting") {
                connection.value = info.value.authenticated ? "connected" : "auth_expired";
            }
        } catch (e) {
            if (e instanceof ApiError && e.code === "offline") connection.value = "offline";
            throw e;
        }
    }

    async function login(password: string, totp: string) {
        busy.value = true;
        loginError.value = "";
        retryAfter.value = 0;
        try {
            await api("POST", "/auth/login", { password, ...(totp ? { totp } : {}) });
            await refresh();
            connection.value = "connected";
            return true;
        } catch (e) {
            if (e instanceof ApiError) {
                loginError.value = e.message;
                retryAfter.value = e.retryAfter ?? 0;
            } else {
                loginError.value = "Something went wrong";
            }
            return false;
        } finally {
            busy.value = false;
        }
    }

    async function logout() {
        try {
            await api("POST", "/auth/logout");
        } finally {
            await refresh().catch(() => {});
            connection.value = "auth_expired";
        }
    }

    /** A request failed with 401 while we thought we were logged in. */
    function expired() {
        connection.value = "auth_expired";
        if (info.value) info.value = { ...info.value, authenticated: false };
    }

    return { info, connection, loginError, retryAfter, busy, refresh, login, logout, expired };
});
