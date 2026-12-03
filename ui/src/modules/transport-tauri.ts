/**
 * Transport for the desktop shell (Tauri). Same interface as the browser one, different wires:
 *   - requests go through the `api` command, which talks to the daemon's Unix socket (no cookie, no login);
 *   - the event stream is owned by the Rust side (the tray needs it while the window is hidden) and arrives here
 *     as `gzg-event` events. A `{type:"closed"}` message means the stream broke.
 * Nothing else in the UI knows which transport is in use.
 */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

import { ApiError, type Transport } from "@/modules/transport";

interface Reply {
    status: number;
    body: string;
}

export function isTauri(): boolean {
    return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** Turn a reply from the command into data or an `ApiError` shaped like the browser transport's. */
export function interpret(reply: Reply): unknown {
    if (reply.status === 204 || reply.body === "") {
        if (reply.status >= 400)
            throw new ApiError(reply.status, "http_" + reply.status, "Request failed");
        return null;
    }
    let data: unknown;
    try {
        data = JSON.parse(reply.body);
    } catch {
        data = reply.body;
    }
    if (reply.status >= 400) {
        const e = (data as { error?: { code?: string; message?: string } } | null)?.error;
        throw new ApiError(
            reply.status,
            e?.code ?? "http_" + reply.status,
            e?.message ?? "Request failed",
        );
    }
    return data;
}

export function createTauriTransport(): Transport {
    return {
        async request(method, path, body) {
            let reply: Reply;
            try {
                reply = await invoke<Reply>("api", {
                    method,
                    path: "/api/v1" + path,
                    body: body === undefined ? null : JSON.stringify(body),
                });
            } catch (e) {
                // the command reports a missing socket as "offline: ..."
                const text = String(e);
                if (text.startsWith("offline:"))
                    throw new ApiError(0, "offline", "Cannot reach the Gozargah service");
                throw new ApiError(0, "desktop", text);
            }
            return interpret(reply);
        },
        events(_channels, onMessage, onClose) {
            // the shell already subscribed to every channel; filtering by `_channels` is not needed on this side
            let unlisten: (() => void) | null = null;
            let closed = false;
            void listen<Record<string, unknown>>("gzg-event", (ev) => {
                if (ev.payload.type === "closed") {
                    if (!closed) {
                        closed = true;
                        onClose("closed");
                    }
                    return;
                }
                onMessage(ev.payload);
            }).then((fn) => {
                if (closed) fn();
                else unlisten = fn;
            });
            return {
                close() {
                    closed = true;
                    unlisten?.();
                },
            };
        },
    };
}
