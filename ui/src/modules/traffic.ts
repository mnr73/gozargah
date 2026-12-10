/** Pure helpers of the Traffic Monitor: filtering, search, and the text of the "Why" panel. */
import { bytes, duration, exeName } from "@/modules/format";
import { type Route, routeOf } from "@/modules/summary";
import type { Connection } from "@/modules/types";

export type RouteFilter = "all" | Route | "trouble";

export function matchesFilter(c: Connection, f: RouteFilter, now = Date.now()): boolean {
    return f === "all" || (f === "trouble" ? troubleOf(c, now) !== null : routeOf(c) === f);
}

/** Search across the app, destination name, address, port and rule id; every word must match somewhere. */
export function matchesSearch(c: Connection, q: string): boolean {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return true;
    const hay = [
        exeName(c.exe),
        c.exe ?? "",
        c.dst_domain ?? "",
        c.dst_ip,
        String(c.dst_port),
        c.proto,
        c.rule_id ?? "",
        c.proxy_id ?? "",
        String(c.pid ?? ""),
    ]
        .join(" ")
        .toLowerCase();
    return words.every((w) => hay.includes(w));
}

export function destination(c: Connection): string {
    return c.dst_domain ?? c.dst_ip;
}

export function filterConnections(
    list: Connection[],
    f: RouteFilter,
    q: string,
    now = Date.now(),
): Connection[] {
    return list.filter((c) => matchesFilter(c, f, now) && matchesSearch(c, q));
}

/**
 * How long a connection may wait for its FIRST reply before it is called "not working". Programs open and drop slow
 * connections on their own within about a second (a browser racing two addresses, for one), and counting those
 * would paint a fifth of the list yellow for nothing. Three seconds leaves the ones that really hang.
 */
export const NO_REPLY_MS = 3000;

/**
 * - `connect`: the daemon could not open it at all (refused, timed out, the proxy is gone). It records an error.
 * - `no_reply`: TCP, something was sent, nothing came back, for at least `NO_REPLY_MS` (still counting while open).
 *
 * Not flagged on purpose: a connection a rule blocks (it has its own red badge), UDP (QUIC with no answer is normal:
 * the browser falls back to TCP), and a connection that sent nothing (an idle or server-first protocol).
 */
export type Trouble = "connect" | "no_reply";

export function troubleOf(c: Connection, now: number): Trouble | null {
    if (routeOf(c) === "block") return null;
    if (c.error) return "connect";
    if (c.proto !== "tcp") return null;
    const waited = (c.ended_ms ?? now) - c.started_ms;
    return c.bytes_up > 0 && c.bytes_down === 0 && waited >= NO_REPLY_MS ? "no_reply" : null;
}

export function countTrouble(list: Connection[], now: number): number {
    return list.reduce((n, c) => n + (troubleOf(c, now) ? 1 : 0), 0);
}

/** The short line under the route badge in the list. */
export function troubleText(c: Connection, now: number): string {
    const t = troubleOf(c, now);
    if (t === "connect") return "Could not connect";
    if (t !== "no_reply") return "";
    const waited = duration((c.ended_ms ?? now) - c.started_ms);
    return c.ended_ms == null ? `No reply for ${waited}` : `No reply, gave up after ${waited}`;
}

/** What to tell the person in the panel, and the first thing worth trying. */
export function troubleHint(c: Connection, now: number): string {
    const t = troubleOf(c, now);
    if (!t) return "";
    const what =
        t === "connect"
            ? "Gozargah could not open this connection the way it is being sent now."
            : `Gozargah sent ${bytes(c.bytes_up)} and got nothing back${
                  c.ended_ms == null ? " so far" : ""
              }. The site is probably not reachable the way it is being sent now.`;
    const next =
        routeOf(c) === "direct"
            ? "If it is blocked for you, send it through a proxy."
            : "Try another proxy, or send it directly if the site is not blocked for you.";
    return `${what} ${next}`;
}

/** `as JSON` copy of a connection, without the noisy trace. */
export function connectionJson(c: Connection): string {
    return JSON.stringify({ ...c, trace: undefined }, null, 2);
}

export type MatchPart = "app" | "domain" | "suffix" | "ip" | "port" | "proto";

export interface PartOption {
    id: MatchPart;
    label: string;
    /** The value of THIS connection that the rule would match, shown on the chip. */
    value: string;
    /** Why a part cannot be chosen (no known application, no domain seen). Disabled chips show it. */
    unavailable?: string;
}

/** Everything a rule could be built on for this connection, in the order the chips are shown. */
/**
 * The parent name that covers every sub-domain: `a1b2.dns4.browserleaks.net` -> `browserleaks.net`. Two-label names
 * (`example.com`) are their own parent. Names under well-known two-part suffixes (`co.uk`, `com.au`, ...) keep three
 * labels. This is a heuristic, not the public-suffix list: the rule it makes is shown to the user before it is created.
 */
export function parentDomain(name: string): string {
    const labels = name.toLowerCase().replace(/\.$/, "").split(".");
    if (labels.length <= 2) return labels.join(".");
    const twoPart = new Set(["co", "com", "org", "net", "gov", "ac", "edu"]);
    const keep =
        twoPart.has(labels[labels.length - 2]) && labels[labels.length - 1].length === 2 ? 3 : 2;
    return labels.slice(-keep).join(".");
}

export function partOptions(c: Connection): PartOption[] {
    return [
        {
            id: "app",
            label: "Application",
            value: exeName(c.exe),
            unavailable: c.exe ? undefined : "This connection has no known application",
        },
        {
            id: "domain",
            label: "Domain",
            value: c.dst_domain ?? "",
            unavailable: c.dst_domain ? undefined : "No domain name was seen for this connection",
        },
        {
            id: "suffix",
            label: "Domain and its sub-domains",
            value: c.dst_domain ? `*.${parentDomain(c.dst_domain)}` : "",
            unavailable: c.dst_domain ? undefined : "No domain name was seen for this connection",
        },
        { id: "ip", label: "IP address", value: c.dst_ip },
        { id: "port", label: "Port", value: String(c.dst_port) },
        { id: "proto", label: "Protocol", value: c.proto.toUpperCase() },
    ];
}

/** What a click on \"Block\" etc. used to build without asking: the application and where it went. */
export function defaultParts(c: Connection): MatchPart[] {
    const parts: MatchPart[] = [];
    if (c.exe) parts.push("app");
    parts.push(c.dst_domain ? "domain" : "ip");
    return parts;
}

/** Keep only parts that exist for this connection (a toggled-on part can disappear when the row is replaced). */
export function usableParts(c: Connection, parts: MatchPart[]): MatchPart[] {
    const ok = new Set(
        partOptions(c)
            .filter((o) => !o.unavailable)
            .map((o) => o.id),
    );
    return parts.filter((p) => ok.has(p));
}

/** Plain-language description of the rule that the chosen parts make, for the preview line. */
export function ruleSentence(c: Connection, parts: MatchPart[]): string {
    const chosen = new Set(usableParts(c, parts));
    if (!chosen.size) return "Choose at least one thing to match.";
    const who = chosen.has("app")
        ? `Every connection from ${exeName(c.exe)}`
        : "Every connection from any application";
    const where: string[] = [];
    if (chosen.has("domain")) where.push(c.dst_domain as string);
    if (chosen.has("suffix"))
        where.push(`${parentDomain(c.dst_domain as string)} and every sub-domain of it`);
    if (chosen.has("ip")) where.push(c.dst_ip);
    const dest = where.length ? ` to ${where.join(" and ")}` : "";
    const extra: string[] = [];
    if (chosen.has("port")) extra.push(`port ${c.dst_port}`);
    if (chosen.has("proto")) extra.push(c.proto.toUpperCase());
    const tail = extra.length ? ` on ${extra.join(", ")}` : "";
    // the daemon needs every chosen part to hold, so the parts are joined with "and", never "or"
    return `${who}${dest}${tail}.`;
}

/** Turn one part on or off. A name and "name and sub-domains" say the same thing twice, so choosing one drops the other. */
export function toggleScopePart(parts: MatchPart[], id: MatchPart): MatchPart[] {
    if (parts.includes(id)) return parts.filter((x) => x !== id);
    const rival = id === "domain" ? "suffix" : id === "suffix" ? "domain" : null;
    return [...parts.filter((x) => x !== rival), id];
}

/** One sentence on why the daemon decided this way, for the top of the panel (the full trace stays under Details). */
export function decisionReason(c: Connection): string {
    const steps = (c.trace ?? []) as unknown as Array<Record<string, unknown>>;
    const has = (name: string) => steps.some((t) => t.step === name);
    if (has("bypass")) return "This program is on the bypass list, so no rule was checked.";
    if (has("lan_bypass")) return "The address is on your local network, so it went out directly.";
    if (has("proxy_down"))
        return "The proxy is down, so it was blocked instead of going out unprotected.";
    if (c.rule_id) return "One of your rules matched it. Open Details to see which.";
    return "No rule matched, so the profile's default action applied.";
}

/** A rule on only the port or only the protocol catches a lot of unrelated traffic: warn before it is created. */
export function broadWarning(c: Connection, parts: MatchPart[]): string {
    const chosen = new Set(usableParts(c, parts));
    if (
        chosen.size &&
        !chosen.has("app") &&
        !chosen.has("domain") &&
        !chosen.has("suffix") &&
        !chosen.has("ip")
    ) {
        return "This catches every program on this computer that uses it. It is rarely what you want.";
    }
    return "";
}

export interface AppGroup {
    /** The executable path; empty for connections whose process is unknown. */
    key: string;
    name: string;
    conns: Connection[];
    /** Connections that have not ended yet. */
    open: number;
    up: number;
    down: number;
    routes: Record<Route, number>;
}

/**
 * Group connections by the program that made them. The order is alphabetical, not "latest activity": a table that
 * reshuffles while you read it is worse than one that stays put. Connections keep their incoming order inside a group.
 */
export function groupByApp(list: Connection[]): AppGroup[] {
    const by = new Map<string, AppGroup>();
    for (const c of list) {
        const key = c.exe ?? "";
        let g = by.get(key);
        if (!g) {
            g = {
                key,
                name: key ? exeName(key) : "Unknown process",
                conns: [],
                open: 0,
                up: 0,
                down: 0,
                routes: { proxy: 0, direct: 0, block: 0 },
            };
            by.set(key, g);
        }
        g.conns.push(c);
        if (c.ended_ms == null) g.open++;
        g.up += c.bytes_up;
        g.down += c.bytes_down;
        g.routes[routeOf(c)]++;
    }
    return [...by.values()].sort(
        (a, b) => a.name.localeCompare(b.name) || a.key.localeCompare(b.key),
    );
}

/**
 * How many rows each group may draw so that the total stays within `budget` and EVERY group shows something.
 * Every group first gets up to `floor` rows (as many as it has); what is left is handed out in order. A group that is
 * collapsed gets none and costs nothing. Returns one number per group, in the input order.
 */
export function shareRows(
    sizes: number[],
    collapsed: boolean[],
    budget: number,
    floor = 8,
): number[] {
    const open = sizes.map((n, i) => (collapsed[i] ? 0 : n));
    const give = open.map((n) => Math.min(n, floor));
    let left = budget - give.reduce((a, b) => a + b, 0);
    // if even the floors do not fit, the first groups win (the table stays in a stable order)
    if (left < 0) {
        let over = -left;
        for (let i = give.length - 1; i >= 0 && over > 0; i--) {
            const cut = Math.min(give[i], over);
            give[i] -= cut;
            over -= cut;
        }
        return give;
    }
    for (let i = 0; i < give.length && left > 0; i++) {
        const more = Math.min(open[i] - give[i], left);
        give[i] += more;
        left -= more;
    }
    return give;
}

/**
 * Why a rule built from this connection cannot be a domain rule. Empty when the name is known. Shown above the chips
 * so "Domain is greyed out" is explained, and the user learns that an address rule only covers THAT address.
 */
export function nameNote(c: Connection): string {
    if (c.dst_domain) return "";
    return "No name was recorded for this connection (the program did not use Gozargah's DNS and sent no readable name), so a rule can only match its IP address. Sites behind a CDN change address, and a rule on one address will not cover the next.";
}

/** The list after adding `exe` (same list when it is already there). */
export function withBypass(list: string[], exe: string): string[] {
    return list.includes(exe) ? list : [...list, exe];
}

export function withoutBypass(list: string[], exe: string): string[] {
    return list.filter((x) => x !== exe);
}

/**
 * Why adding this program to the bypass list needs care. The bypass list is not a rule: it is checked BEFORE every rule
 * and before the profile's default, and it keeps working when a proxy is down, so it is meant for the proxy core
 * itself (sing-box, xray) and for little else.
 */
export function bypassWarning(exe: string): string {
    return `${exeName(exe)} will always go direct: no rule and no block profile will apply to it, and it will keep working when the proxy is down. Use this for the proxy program itself (sing-box, xray), not for a program you only want to stay unproxied: for that, make an "Allow direct" rule.`;
}
