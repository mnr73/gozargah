/** Pure helpers of the Proxies page: draft handling and early validation (the daemon validates again). */
import type { Proxy, ProxyHealth, ProxyInput } from "@/modules/types";

export interface ProxyDraft {
    name: string;
    kind: "socks5" | "http" | "https";
    host: string;
    port: string;
    username: string;
    password: string;
    udp: "auto" | "on" | "off";
}

export function emptyDraft(): ProxyDraft {
    return {
        name: "",
        kind: "socks5",
        host: "127.0.0.1",
        port: "10808",
        username: "",
        password: "",
        udp: "auto",
    };
}

export function toDraft(p: Proxy): ProxyDraft {
    return {
        name: p.name,
        kind: p.kind as ProxyDraft["kind"],
        host: p.host,
        port: String(p.port),
        username: p.username ?? "",
        password: "", // never returned by the API; empty means "keep the stored one" when editing
        udp: p.udp as ProxyDraft["udp"],
    };
}

export type DraftErrors = Partial<Record<"name" | "host" | "port", string>>;

export function validate(d: ProxyDraft): DraftErrors {
    const e: DraftErrors = {};
    if (!d.name.trim()) e.name = "Give it a name you will recognise";
    const host = d.host.trim();
    if (!host) e.host = "Enter an address";
    else if (/\s|\//.test(host))
        e.host = "Only the host name or address, without http:// or a path";
    if (!/^\d{1,5}$/.test(d.port.trim()) || Number(d.port) < 1 || Number(d.port) > 65535)
        e.port = "A port from 1 to 65535";
    return e;
}

export function toInput(d: ProxyDraft, keepPassword: boolean): ProxyInput {
    const body: ProxyInput = {
        name: d.name.trim(),
        kind: d.kind,
        host: d.host.trim(),
        port: Number(d.port),
        username: d.username.trim() || null,
        udp: d.udp,
    };
    // PUT: omitting `password` keeps the stored one. Only send it when the user typed one.
    if (d.password !== "" || !keepPassword) {
        if (d.password !== "") body.password = d.password;
    }
    return body;
}

export type HealthTone = "ok" | "warn" | "bad" | "off";

export function healthTone(h: ProxyHealth | undefined): HealthTone {
    if (!h) return "off";
    if (h.state === "up") return "ok";
    if (h.state === "down") return "bad";
    return "warn";
}

export function healthText(h: ProxyHealth | undefined): string {
    if (!h) return "Not checked yet";
    if (h.state === "up")
        return h.latency_ms != null ? `Connected · ${h.latency_ms} ms` : "Connected";
    if (h.state === "down") return "Not reachable: traffic using it is blocked";
    return h.state;
}

export const KIND_LABEL: Record<string, string> = {
    socks5: "SOCKS5",
    http: "HTTP CONNECT",
    https: "HTTPS CONNECT",
};
