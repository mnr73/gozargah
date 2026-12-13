/** Pure helpers of the DNS Servers page. The daemon validates everything again; these only give fast, readable hints. */
import type { Status } from "@/modules/types";

export interface DnsRecord {
    name: string;
    ips: string[];
    enabled: boolean;
}

export interface DnsServerRule {
    domain: string;
    servers: string[];
    enabled: boolean;
}

export interface DnsImportResult {
    upstreams: number;
    records: number;
    server_rules: number;
    skipped: { line: number; text: string; reason: string }[];
    dry_run: boolean;
}

/** A name pattern the way the daemon cleans it: lower case, `*.` and surrounding dots dropped. `null` when invalid. */
export function cleanName(v: string): string | null {
    const t = v
        .trim()
        .replace(/^\*\./, "")
        .replace(/^\.+|\.+$/g, "")
        .toLowerCase();
    if (!t || t.length > 253) return null;
    const ok = t.split(".").every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l));
    return ok ? t : null;
}

export function nameError(v: string): string {
    if (!v.trim()) return "Enter a domain name";
    return cleanName(v) ? "" : "This is not a valid domain name";
}

/** `1.2.3.4`, `1.2.3.4:5353`, `::1`, `[::1]:5353`. */
export function isServer(v: string): boolean {
    const t = v.trim();
    const port = (p: string) => /^\d+$/.test(p) && +p > 0 && +p < 65536;
    const v4 = (a: string) =>
        /^(\d{1,3}\.){3}\d{1,3}$/.test(a) && a.split(".").every((x) => +x <= 255);
    // an IPv6 address has at least two colons, and only groups of hex digits between them (`8.8.8.8:0` has one)
    const v6 = (a: string) =>
        (a.match(/:/g) ?? []).length >= 2 &&
        /^[0-9a-fA-F:]+(\.[0-9.]+)?$/.test(a) &&
        !/:::/.test(a);
    const m = /^\[(.+)\]:(\d+)$/.exec(t);
    if (m) return v6(m[1]) && port(m[2]);
    if (v4(t) || v6(t)) return true;
    const [h, p, ...rest] = t.split(":");
    return rest.length === 0 && p !== undefined && v4(h) && port(p);
}

export function splitList(v: string): string[] {
    return v.split(/[\s,]+/).filter(Boolean);
}

export function serversError(v: string, required = false): string {
    const list = splitList(v);
    if (required && list.length === 0) return "Enter at least one server address";
    const bad = list.find((x) => !isServer(x));
    return bad ? `"${bad}" is not an IP address (add :port if it is not 53)` : "";
}

export function isIp(v: string): boolean {
    return isServer(v) && !/^\[/.test(v) && !/^[^:]+:\d+$/.test(v);
}

export function ipsError(v: string): string {
    const bad = splitList(v).find((x) => !isIp(x));
    return bad ? `"${bad}" is not an IP address` : "";
}

export interface DnsModeView {
    tone: "ok" | "warn";
    title: string;
    detail: string;
    /** The records, server rules and servers on the page are NOT applied to any program right now. */
    inactive: boolean;
    /** What the user can do about it, when there is something. */
    fix?: "enable_dns";
}

/**
 * One line for what Gozargah does with a lookup. Records and servers only reach programs while the port-53 redirect
 * is really in the firewall (`active`), so that comes first: a page full of records must not look like it works while
 * "How DNS is handled" is Off or capture is off.
 */
export function dnsMode(d: Status["dns"], captureOn = true): DnsModeView {
    if (!d.enabled)
        return {
            tone: "warn",
            title: "Not in effect: Gozargah is not answering DNS",
            detail: "How DNS is handled is set to Off, so Gozargah does not catch programs' lookups. They ask their own servers and none of the records, server rules or servers below apply. They are kept and apply again when you choose another mode.",
            inactive: true,
            fix: "enable_dns",
        };
    if (!d.active)
        return {
            tone: "warn",
            title: captureOn ? "Not in effect: the redirect is missing" : "Waiting for capture",
            detail: captureOn
                ? "Gozargah is set to answer DNS, but the port-53 redirect was not found in the firewall, so nothing below applies right now."
                : "Gozargah is set to answer DNS, but lookups are only caught while capture is on. Turn capture on from the Dashboard; until then nothing below applies.",
            inactive: true,
        };
    if (d.encrypt)
        return {
            tone: "ok",
            title: "Answering, encrypted (DoH)",
            detail: "Gozargah answers every lookup itself and asks the DoH provider you chose. Your own records and server rules below come first.",
            inactive: false,
        };
    const who = d.upstreams.length
        ? d.upstreams.join(", ")
        : "the resolver each program asked (your system's DNS)";
    return {
        tone: "warn",
        title: "Answering, plain text (not encrypted)",
        detail: `Gozargah answers every lookup itself, but asks ${who} in plain text. Anyone on your network can see these lookups. Records you wrote are answered locally and never leave this computer.`,
        inactive: false,
    };
}

/** Where an answer came from, for the query list. */
export function sourceLabel(s: string): {
    text: string;
    tone: "direct" | "neutral" | "warn" | "accent";
} {
    switch (s) {
        case "doh":
            return { text: "Encrypted (DoH)", tone: "direct" };
        case "cache":
            return { text: "Cache", tone: "neutral" };
        case "record":
            return { text: "Your record", tone: "accent" };
        case "direct":
            return { text: "Plain text (on purpose)", tone: "warn" };
        case "plain_fallback":
            return { text: "Plain text (fallback)", tone: "warn" };
        case "failed":
            return { text: "Failed", tone: "warn" };
        default:
            return { text: s, tone: "neutral" };
    }
}

export const IMPORT_EXAMPLE = [
    "# a dnsmasq file. Only these lines are used; the rest is listed back as not used.",
    "address=/api.example.com/10.0.0.5     # a fixed answer for the name and its sub-domains",
    "address=/ads.example.net/#            # # means: this name does not exist (blocked)",
    "server=8.8.8.8                        # a plain upstream",
    "server=/corp.example/10.0.0.53        # an upstream for one domain only",
].join("\n");
