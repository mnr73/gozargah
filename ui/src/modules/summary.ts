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

/**
 * Keep the newest `max` connections AND every open one. The table is a window over history, but "active" must be
 * true: a long-lived connection (SSH, a download) is older than thousands of short ones and must not fall out of it.
 */
export function windowed(list: Connection[], max: number): Connection[] {
    if (list.length <= max) return list;
    const head = list.slice(0, max);
    const kept = new Set(head.map((c) => c.id));
    return [...head, ...list.slice(max).filter((c) => c.ended_ms == null && !kept.has(c.id))];
}

/**
 * Put DNS entries that just arrived (oldest first, as the daemon sends them) in front of the list the page holds
 * (newest first). An entry the page already holds, because the page fetched it AND the live feed delivered it, is
 * kept once: `seq` is the daemon's own number for it, so a repeat is never a second lookup.
 */
export function mergeDns<T extends { seq?: number }>(held: T[], arrived: T[], cap: number): T[] {
    const seen = new Set(held.map((e) => e.seq).filter((n): n is number => n !== undefined));
    const fresh = arrived.filter((e) => e.seq === undefined || !seen.has(e.seq));
    return [...fresh.reverse(), ...held].slice(0, cap);
}

/** Merge two lists by id (the first wins), newest first. */
export function mergeConnections(a: Connection[], b: Connection[]): Connection[] {
    const seen = new Set(a.map((c) => c.id));
    return [...a, ...b.filter((c) => !seen.has(c.id))].sort((x, y) => y.id - x.id);
}

/**
 * The bytes of a connection that is still open only reach the page when it closes. This takes the byte counts of the
 * open connections as the daemon has them now and puts them into the rows the page holds. A row that already ended
 * here, or that the daemon no longer lists as open, is left alone: the close event brings its final numbers.
 * Returns the SAME array when nothing changed, so a quiet poll does not redraw the list.
 */
export function applyOpenBytes(list: Connection[], open: Connection[]): Connection[] {
    const fresh = new Map(open.map((c) => [c.id, c]));
    let changed = false;
    const next = list.map((c) => {
        if (c.ended_ms != null) return c;
        const f = fresh.get(c.id);
        if (!f || (f.bytes_up === c.bytes_up && f.bytes_down === c.bytes_down)) return c;
        changed = true;
        return { ...c, bytes_up: f.bytes_up, bytes_down: f.bytes_down };
    });
    return changed ? next : list;
}
