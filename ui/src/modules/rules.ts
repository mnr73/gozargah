/** Pure helpers of the Rules page: describing matchers, building them from the wizard, and validating a draft. */
import type { Action, Matcher, Rule } from "@/modules/types";

/** The matcher kinds the wizard offers, in the order of the design ("What should this rule match?"). */
export type MatchKind =
    | "app_name"
    | "app"
    | "domain_suffix"
    | "domain_exact"
    | "domain_keyword"
    | "domain_regex"
    | "ip"
    | "cidr"
    | "port"
    | "protocol"
    | "unknown_process";

export interface KindInfo {
    kind: MatchKind;
    label: string;
    hint: string;
    placeholder?: string;
}

export const KINDS: KindInfo[] = [
    {
        kind: "app_name",
        label: "Application name",
        hint: "The program's file name; wildcards allowed",
        placeholder: "firefox",
    },
    {
        kind: "app",
        label: "Application path",
        hint: "Full path of the program; wildcards allowed",
        placeholder: "/usr/bin/curl",
    },
    {
        kind: "domain_suffix",
        label: "Domain and its subdomains",
        hint: "example.com also matches www.example.com",
        placeholder: "example.com",
    },
    {
        kind: "domain_exact",
        label: "Exact domain",
        hint: "Only this name",
        placeholder: "www.example.com",
    },
    {
        kind: "domain_keyword",
        label: "Domain contains",
        hint: "Any name that contains this text",
        placeholder: "ads",
    },
    {
        kind: "domain_regex",
        label: "Domain pattern (regex)",
        hint: "Advanced: a regular expression",
        placeholder: "^cdn[0-9]+\\.example\\.com$",
    },
    { kind: "ip", label: "IP address", hint: "One address", placeholder: "203.0.113.7" },
    {
        kind: "cidr",
        label: "Network (CIDR)",
        hint: "A range of addresses",
        placeholder: "10.0.0.0/8",
    },
    { kind: "port", label: "Port or port range", hint: "443 or 8000-8100", placeholder: "443" },
    { kind: "protocol", label: "Protocol", hint: "TCP or UDP" },
    {
        kind: "unknown_process",
        label: "Unidentified program",
        hint: "Connections whose program could not be determined",
    },
];

export interface DraftMatcher {
    kind: MatchKind;
    value: string;
}

export function describeMatcher(m: Matcher): string {
    const x = m as unknown as Record<string, unknown>;
    switch (m.type) {
        case "app_name":
            return `app ${x.name}`;
        case "app":
            return `path ${x.exe}`;
        case "cmdline":
            return `command line ${x.glob}`;
        case "domain_exact":
            return `domain ${x.domain}`;
        case "domain_suffix":
            return `*.${x.suffix}`;
        case "domain_keyword":
            return `domain contains "${x.keyword}"`;
        case "domain_regex":
            return `domain ~ ${x.regex}`;
        case "ip":
            return `IP ${x.ip}`;
        case "cidr":
            return `network ${x.cidr}`;
        case "port":
            return x.from === x.to ? `port ${x.from}` : `ports ${x.from}-${x.to}`;
        case "protocol":
            return String(x.proto).toUpperCase();
        case "unknown_process":
            return "unidentified program";
        default:
            return String(m.type);
    }
}

export function describeMatchers(ms: Matcher[]): string {
    return ms.length ? ms.map(describeMatcher).join(" and ") : "Everything";
}

export function describeAction(
    a: Action,
    proxyName: (id: string) => string,
    profileName: (id: string) => string = (id) => id,
): string {
    return a.type === "proxy"
        ? `Via ${proxyName(a.proxy_id)}`
        : a.type === "profile"
          ? `To ${profileName(a.profile_id)}`
          : a.type === "direct"
            ? "Direct"
            : "Block";
}

/** Parse `443` or `8000-8100`. */
export function parsePorts(v: string): { from: number; to: number } | null {
    const m = /^\s*(\d{1,5})\s*(?:-\s*(\d{1,5}))?\s*$/.exec(v);
    if (!m) return null;
    const from = Number(m[1]);
    const to = m[2] === undefined ? from : Number(m[2]);
    if (from < 1 || to > 65535 || from > to) return null;
    return { from, to };
}

/** The error for one draft matcher, or "" when it is fine. The daemon validates again; this only gives early feedback. */
export function matcherError(d: DraftMatcher): string {
    const v = d.value.trim();
    switch (d.kind) {
        case "protocol":
            return v === "tcp" || v === "udp" ? "" : "Choose TCP or UDP";
        case "unknown_process":
            return "";
        case "port":
            return parsePorts(v) ? "" : "Use a port like 443 or a range like 8000-8100";
        case "ip":
            return /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ||
                (v.includes(":") && /^[0-9a-fA-F:.]+$/.test(v))
                ? ""
                : "Not an IP address";
        case "cidr":
            return /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(v) ? "" : "Use a network like 10.0.0.0/8";
        case "domain_regex":
            try {
                new RegExp(v);
                return v ? "" : "Enter a pattern";
            } catch {
                return "This is not a valid regular expression";
            }
        default:
            return v ? "" : "Enter a value";
    }
}

export function buildMatcher(d: DraftMatcher): Matcher {
    const v = d.value.trim();
    switch (d.kind) {
        case "app_name":
            return { type: "app_name", name: v } as Matcher;
        case "app":
            return { type: "app", exe: v } as Matcher;
        case "domain_suffix":
            return { type: "domain_suffix", suffix: v.replace(/^\*?\./, "") } as Matcher;
        case "domain_exact":
            return { type: "domain_exact", domain: v } as Matcher;
        case "domain_keyword":
            return { type: "domain_keyword", keyword: v } as Matcher;
        case "domain_regex":
            return { type: "domain_regex", regex: v } as Matcher;
        case "ip":
            return { type: "ip", ip: v } as Matcher;
        case "cidr":
            return { type: "cidr", cidr: v } as Matcher;
        case "port":
            return { type: "port", ...parsePorts(v)! } as Matcher;
        case "protocol":
            return { type: "protocol", proto: v } as Matcher;
        case "unknown_process":
            return { type: "unknown_process" } as Matcher;
    }
}

/** Read a stored matcher back into the editor (round trip with `buildMatcher`). */
export function toDraft(m: Matcher): DraftMatcher | null {
    const x = m as unknown as Record<string, string | number>;
    switch (m.type) {
        case "app_name":
            return { kind: "app_name", value: String(x.name) };
        case "app":
            return { kind: "app", value: String(x.exe) };
        case "domain_suffix":
            return { kind: "domain_suffix", value: String(x.suffix) };
        case "domain_exact":
            return { kind: "domain_exact", value: String(x.domain) };
        case "domain_keyword":
            return { kind: "domain_keyword", value: String(x.keyword) };
        case "domain_regex":
            return { kind: "domain_regex", value: String(x.regex) };
        case "ip":
            return { kind: "ip", value: String(x.ip) };
        case "cidr":
            return { kind: "cidr", value: String(x.cidr) };
        case "port":
            return { kind: "port", value: x.from === x.to ? String(x.from) : `${x.from}-${x.to}` };
        case "protocol":
            return { kind: "protocol", value: String(x.proto) };
        case "unknown_process":
            return { kind: "unknown_process", value: "" };
        default:
            return null; // cmdline: editable only as JSON for now
    }
}

export function sortedRules(rules: Rule[]): Rule[] {
    return [...rules].sort((a, b) => a.priority - b.priority);
}

/**
 * The priority changes that put `moved` at position `index` (0-based) among the other rules.
 *
 * The engine sorts by priority and keeps file order for equal values, so a tie is NOT a safe way to say "right after
 * that one". When there is a free number between the two neighbours one change is enough; otherwise the whole list
 * is renumbered 0..n so the order is explicit and the API never has to guess.
 */
export function movePlan(
    rules: Rule[],
    movedId: string,
    index: number,
): { id: string; priority: number }[] {
    const others = sortedRules(rules.filter((r) => r.id !== movedId));
    const at = Math.max(0, Math.min(index, others.length));
    if (!others.length) return [{ id: movedId, priority: 0 }];
    if (at === 0) return [{ id: movedId, priority: others[0].priority - 1 }];
    if (at === others.length)
        return [{ id: movedId, priority: others[others.length - 1].priority + 1 }];
    const a = others[at - 1].priority;
    const b = others[at].priority;
    if (b - a > 1) return [{ id: movedId, priority: a + Math.floor((b - a) / 2) }];
    const order = [
        ...others.slice(0, at).map((r) => r.id),
        movedId,
        ...others.slice(at).map((r) => r.id),
    ];
    const byId = new Map(rules.map((r) => [r.id, r.priority]));
    return order.map((id, i) => ({ id, priority: i })).filter((c) => byId.get(c.id) !== c.priority);
}
