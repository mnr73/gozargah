/** Pure helpers of the DNS and Security pages. */
import type { Features, LeakTest } from "@/modules/types";

export const PROVIDERS = [
    { value: "cloudflare", label: "Cloudflare", host: "cloudflare-dns.com" },
    { value: "google", label: "Google", host: "dns.google" },
    { value: "quad9", label: "Quad9", host: "dns.quad9.net" },
    { value: "adguard", label: "AdGuard", host: "dns.adguard-dns.com" },
    { value: "custom", label: "Custom DoH server", host: "" },
];

export const QTYPE: Record<number, string> = {
    1: "A",
    2: "NS",
    5: "CNAME",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
};
export const qtypeName = (n: number) => QTYPE[n] ?? String(n);

const RCODE: Record<number, string> = { 0: "No addresses", 2: "Server failure", 3: "No such name" };
export const rcodeText = (n: number) => RCODE[n] ?? `error ${n}`;

export type DnsRoute = { type: "auto" } | { type: "direct" } | { type: "proxy"; proxy_id: string };

export function routeValue(r: { type: string; proxy_id?: string } | undefined): string {
    return !r ? "auto" : r.type === "proxy" ? `proxy:${r.proxy_id}` : r.type;
}

export function parseRoute(v: string): DnsRoute {
    if (v.startsWith("proxy:")) return { type: "proxy", proxy_id: v.slice(6) };
    return v === "direct" ? { type: "direct" } : { type: "auto" };
}

/** A DoH URL must be https and have a host. */
export function customUrlError(v: string): string {
    if (!v.trim()) return "Enter the address of the DoH server";
    try {
        const u = new URL(v.trim());
        if (u.protocol !== "https:") return "A DoH address must start with https://";
        return u.hostname ? "" : "Missing host name";
    } catch {
        return "This is not a valid address";
    }
}

export function bootstrapList(v: string): string[] {
    return v.split(/[\s,]+/).filter(Boolean);
}

export function bootstrapError(v: string): string {
    const bad = bootstrapList(v).find(
        (x) =>
            !/^(\d{1,3}\.){3}\d{1,3}$/.test(x) && !(x.includes(":") && /^[0-9a-fA-F:]+$/.test(x)),
    );
    return bad ? `"${bad}" is not an IP address` : "";
}

export type CheckState = "on" | "off";

export interface Check {
    id: string;
    title: string;
    detail: string;
    /** Read back from the running firewall, not from the setting. */
    active: boolean;
    packets?: number;
}

/** What the firewall really holds, in the order the Security page shows it. */
export function checks(f: Features): Check[] {
    return [
        {
            id: "dns_redirect",
            title: "DNS redirect",
            detail: "All DNS from every app goes to the encrypted resolver",
            active: f.dns_redirect,
        },
        {
            id: "dns_leak_guard",
            title: "DNS leak guard",
            detail: "Plain DNS that escapes the redirect is dropped",
            active: f.dns_leak_guard,
            packets: f.dns_leak_packets,
        },
        {
            id: "dot_block",
            title: "DNS-over-TLS block",
            detail: "Apps cannot bypass the resolver with port 853",
            active: f.dot_block,
        },
        {
            id: "doh_block",
            title: "Known DoH servers block",
            detail: "Apps cannot use their own DoH provider",
            active: f.doh_block,
        },
        {
            id: "ipv6_block",
            title: "IPv6 block",
            detail: "Stops IPv6 from bypassing IPv4 rules",
            active: f.ipv6_block,
            packets: f.ipv6_block_packets,
        },
        {
            id: "kill_switch",
            title: "Kill switch",
            detail: "Cuts all other traffic if Gozargah stops",
            active: f.kill_switch,
            packets: f.ks_packets,
        },
    ];
}

export const LEAK_TITLE: Record<string, string> = {
    dns: "DNS leak",
    ip: "IP address",
    ipv6: "IPv6 leak",
    udp: "UDP leak",
    kill_switch: "Kill switch",
};

export function leakSummary(tests: LeakTest[]): { pass: number; fail: number; unknown: number } {
    const n = { pass: 0, fail: 0, unknown: 0 };
    for (const t of tests) n[t.outcome]++;
    return n;
}

export type DnsScope = "all" | "proxied";

export const SCOPE_OPTIONS: { value: DnsScope; label: string }[] = [
    { value: "all", label: "Every lookup" },
    { value: "proxied", label: "Only names that go through a proxy" },
];

/**
 * What to say about DNS protection. The setting and the reality differ whenever capture is off: the switch can be on
 * while nothing is intercepted, and the page must not show that as protection.
 */
export function dnsState(
    d: { enabled: boolean; active: boolean; encrypt?: boolean },
    captureOn: boolean,
): {
    tone: "ok" | "off" | "warn";
    text: string;
} {
    if (!d.enabled) return { tone: "off", text: "Off: programs use their own DNS servers" };
    // answering is not protecting: plain text is never shown as the green, "protected" state
    if (d.active && d.encrypt === false)
        return {
            tone: "warn",
            text: "Answering in plain text: verified in the firewall, but nothing is encrypted",
        };
    if (d.active) return { tone: "ok", text: "Active, encrypted: verified in the firewall" };
    if (!captureOn) return { tone: "warn", text: "On, but waiting: it starts with capture" };
    return { tone: "warn", text: "On, but not active: the redirect is missing from the firewall" };
}

/** One line for the tray and the dashboard. Says plain text when that is what is really happening. */
export function dnsBadge(d: { enabled: boolean; active: boolean; encrypt?: boolean }): {
    tone: "direct" | "warn";
    text: string;
} {
    if (d.active)
        return d.encrypt === false
            ? { tone: "warn", text: "Plain text" }
            : { tone: "direct", text: "DoH" };
    return { tone: "warn", text: d.enabled ? "Waiting for capture" : "Not handled" };
}

/**
 * How DNS is handled, as ONE choice. Two settings sit behind it (whether Gozargah answers programs' lookups at all,
 * and whether it encrypts them), and "answers but does not encrypt" must be a named state, not a combination of two
 * switches the user has to reason about.
 */
export type DnsMode = "off" | "encrypted" | "plain";

export const DNS_MODES: { value: DnsMode; title: string; detail: string }[] = [
    {
        value: "encrypted",
        title: "Gozargah answers, encrypted (DoH)",
        detail: "Recommended. Every program's lookup is caught and sent encrypted to the provider below. Your records and server rules come first.",
    },
    {
        value: "plain",
        title: "Gozargah answers, plain text",
        detail: "Gozargah still answers every lookup itself, with your records, server rules and servers, but nothing is encrypted. Your network can read these lookups.",
    },
    {
        value: "off",
        title: "Off",
        detail: "Programs ask their own DNS servers, as if Gozargah were not here. Nothing on the DNS pages applies.",
    },
];

export function dnsModeOf(d: { enabled: boolean; encrypt?: boolean }): DnsMode {
    if (!d.enabled) return "off";
    return d.encrypt === false ? "plain" : "encrypted";
}

/** The settings to save for a mode. "Off" keeps the encrypt choice, so turning DNS back on restores what it was. */
export function dnsModePatch(m: DnsMode): { dns_enabled: boolean; dns_encrypt?: boolean } {
    if (m === "off") return { dns_enabled: false };
    return { dns_enabled: true, dns_encrypt: m === "encrypted" };
}

/** What happens to a lookup when DoH fails, in the order the steps are tried. Written for the DNS page and tested. */
export function fallbackChain(f: { plain: boolean; system: boolean; hasServers: boolean }): {
    steps: { id: "doh" | "servers" | "system"; title: string; on: boolean }[];
    outcome: string;
    tone: "ok" | "warn";
} {
    const steps = [
        { id: "doh" as const, title: "Encrypted (DoH), as chosen above", on: true },
        {
            id: "servers" as const,
            title: f.hasServers
                ? "Your servers, in plain text"
                : "The resolver each program asked, in plain text",
            on: f.plain,
        },
        { id: "system" as const, title: "The system's own DNS, in plain text", on: f.system },
    ];
    if (!f.plain && !f.system)
        return {
            steps,
            tone: "ok",
            outcome:
                "If encrypted DNS fails, the lookup fails. Nothing is ever sent in plain text.",
        };
    const names = steps.filter((x) => x.id !== "doh" && x.on).map((x) => x.title.toLowerCase());
    return {
        steps,
        tone: "warn",
        outcome: `If encrypted DNS fails, Gozargah tries ${names.join(", then ")}. Those lookups can be read by your network, and are counted as not encrypted.`,
    };
}
