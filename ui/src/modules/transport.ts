/**
 * The ONLY place that knows how the UI reaches the daemon. Pages and stores call `api()` and `openEvents()` and
 * never see fetch, cookies or WebSocket URLs. A desktop shell (Tauri) can provide its own implementation later by
 * calling `setTransport()` before the app mounts; nothing else changes.
 */

export class ApiError extends Error {
    constructor(
        public status: number,
        public code: string,
        message: string,
        public retryAfter?: number,
    ) {
        super(message);
    }
}

export interface Transport {
    request(method: string, path: string, body?: unknown): Promise<unknown>;
    /** Open the live event stream; `onClose` runs when it ends (network, server, expired session). */
    events(
        channels: string[],
        onMessage: (m: Record<string, unknown>) => void,
        onClose: (reason: "closed" | "unauthorized") => void,
    ): { close(): void };
}

const BASE = "/api/v1";

/** Same-origin browser transport: HTTP + cookie session + WebSocket. */
export function createHttpTransport(): Transport {
    return {
        async request(method, path, body) {
            let res: Response;
            try {
                res = await fetch(BASE + path, {
                    method,
                    credentials: "same-origin",
                    headers:
                        body === undefined ? undefined : { "Content-Type": "application/json" },
                    body: body === undefined ? undefined : JSON.stringify(body),
                });
            } catch {
                throw new ApiError(0, "offline", "Cannot reach the Gozargah service");
            }
            if (res.status === 204) return null;
            const text = await res.text();
            const data: unknown = (() => {
                try {
                    return text ? JSON.parse(text) : null;
                } catch {
                    return text;
                }
            })();
            if (!res.ok) {
                const e = (data as { error?: { code?: string; message?: string } } | null)?.error;
                throw new ApiError(
                    res.status,
                    e?.code ?? "http_" + res.status,
                    e?.message ?? res.statusText,
                    Number(res.headers.get("retry-after")) || undefined,
                );
            }
            return data;
        },
        events(channels, onMessage, onClose) {
            const proto = location.protocol === "https:" ? "wss" : "ws";
            const ws = new WebSocket(
                `${proto}://${location.host}${BASE}/events?channels=${channels.join(",")}`,
            );
            let opened = false;
            ws.onopen = () => (opened = true);
            ws.onmessage = (e) => {
                try {
                    onMessage(JSON.parse(e.data));
                } catch {
                    /* ignore a malformed frame */
                }
            };
            // a refused upgrade (no session) closes before it ever opened
            ws.onclose = () => onClose(opened ? "closed" : "unauthorized");
            return { close: () => ws.close() };
        },
    };
}

let current: Transport = createHttpTransport();

export function setTransport(t: Transport) {
    current = t;
}

export function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    return current.request(method, path, body) as Promise<T>;
}

export function openEvents(
    channels: string[],
    onMessage: (m: Record<string, unknown>) => void,
    onClose: (reason: "closed" | "unauthorized") => void,
) {
    return current.events(channels, onMessage, onClose);
}
