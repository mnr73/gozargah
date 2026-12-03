/** Pure derivations the pages share (testable without a browser). */
import type { Connection, Status } from "@/modules/types";

export type Route = "proxy" | "direct" | "block";

export function routeOf(c: Connection): Route {
    return c.action.type === "proxy" ? "proxy" : c.action.type === "direct" ? "direct" : "block";
}

export function counts(conns: Connection[]) {
    const open = conns.filter((c) => c.ended_ms == null);
    const by = { proxy: 0, direct: 0, block: 0 };
    for (const c of open) by[routeOf(c)]++;
    return { active: open.length, ...by };
}

export interface ProtectionItem {
    label: string;
    on: boolean;
}

/**
 * What the "Leak protection" card says. Green only when the daemon verified the firewall; every protection that is
 * NOT in the running ruleset is listed with `on: false` so the page can show it as missing instead of hiding it.
 */
export function protection(s: Status): {
    tone: "ok" | "bad" | "off";
    title: string;
    detail: string;
    items: ProtectionItem[];
} {
    const f = s.features;
    if (s.security.state === "ok") {
        const items: ProtectionItem[] = [
            { label: f.kill_switch ? "Kill switch" : "Kill switch off", on: f.kill_switch },
            {
                label: f.ipv6_block
                    ? "IPv6 blocked"
                    : s.ipv6 === "pass"
                      ? "IPv6 not managed"
                      : "IPv6 block missing",
                on: f.ipv6_block,
            },
            {
                label: f.dns_redirect ? "DNS intercepted" : "DNS not intercepted",
                on: f.dns_redirect,
            },
        ];
        return {
            tone: "ok",
            title: "Protected",
            detail: items.map((i) => i.label).join(" · "),
            items,
        };
    }
    if (s.security.state === "degraded") {
        return { tone: "bad", title: "Degraded", detail: s.security.reason, items: [] };
    }
    return {
        tone: "off",
        title: "Not protecting",
        detail: "Capture is off. Traffic goes out the normal way.",
        items: [],
    };
}

export function failedLeakTests(s: Status) {
    return s.leak_tests.filter((t) => t.outcome === "fail");
}

/** Bars for the throughput chart: heights as 0..100 percentages of the busiest sample. */
export function bars(samples: { up: number; down: number }[], n = 30) {
    const last = samples.slice(-n);
    const padded = [...Array(Math.max(0, n - last.length)).fill({ up: 0, down: 0 }), ...last];
    const max = Math.max(1, ...padded.map((s) => s.up + s.down));
    return padded.map((s) => ({ up: (s.up / max) * 100, down: (s.down / max) * 100 }));
}
