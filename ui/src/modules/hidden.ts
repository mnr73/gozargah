/**
 * "Hide from the list": a VIEW preference of the Traffic Monitor. A hidden connection is still captured, still
 * decided by the rules and still in the daemon's table; the page just does not draw it. Nothing here touches routing.
 */
import { exeName } from "@/modules/format";
import { parentDomain } from "@/modules/traffic";
import type { Connection } from "@/modules/types";

export type HideKind = "app" | "domain" | "suffix" | "ip";

export interface HideRule {
    kind: HideKind;
    /** app: the program name as the list shows it (so two paths of one name hide together); domain: host; suffix: parent domain (covers sub-domains); ip: address */
    value: string;
}

export interface HideOption extends HideRule {
    /** What the button says. */
    label: string;
}

const norm = (s: string) => s.toLowerCase().replace(/\.$/, "");

export function matchesHide(c: Connection, r: HideRule): boolean {
    switch (r.kind) {
        case "app":
            return !!c.exe && exeName(c.exe) === r.value;
        case "ip":
            return c.dst_ip === r.value;
        case "domain":
            return !!c.dst_domain && norm(c.dst_domain) === r.value;
        case "suffix": {
            if (!c.dst_domain) return false;
            const d = norm(c.dst_domain);
            return d === r.value || d.endsWith(`.${r.value}`);
        }
    }
}

export function isHidden(c: Connection, rules: readonly HideRule[]): boolean {
    return rules.some((r) => matchesHide(c, r));
}

export function sameRule(a: HideRule, b: HideRule): boolean {
    return a.kind === b.kind && a.value === b.value;
}

export function addHide(rules: readonly HideRule[], r: HideRule): HideRule[] {
    return rules.some((x) => sameRule(x, r)) ? [...rules] : [...rules, r];
}

export function removeHide(rules: readonly HideRule[], r: HideRule): HideRule[] {
    return rules.filter((x) => !sameRule(x, r));
}

/** What this connection could be hidden by, most useful first. Parts the connection does not have are left out. */
export function hideOptions(c: Connection): HideOption[] {
    const out: HideOption[] = [];
    if (c.exe)
        out.push({ kind: "app", value: exeName(c.exe), label: `Application ${exeName(c.exe)}` });
    if (c.dst_domain) {
        const d = norm(c.dst_domain);
        const parent = parentDomain(d);
        out.push({ kind: "suffix", value: parent, label: `Domain *.${parent}` });
        if (parent !== d) out.push({ kind: "domain", value: d, label: `Only ${d}` });
    }
    out.push({ kind: "ip", value: c.dst_ip, label: `IP ${c.dst_ip}` });
    return out;
}

export function describeHide(r: HideRule): { kind: string; text: string } {
    switch (r.kind) {
        case "app":
            return { kind: "Application", text: r.value };
        case "suffix":
            return { kind: "Domain + sub-domains", text: `*.${r.value}` };
        case "domain":
            return { kind: "Domain", text: r.value };
        case "ip":
            return { kind: "IP address", text: r.value };
    }
}

/** Reads what was saved; drops anything that is not a valid rule (old versions, hand edits). */
export function cleanRules(raw: unknown): HideRule[] {
    if (!Array.isArray(raw)) return [];
    const kinds = new Set<string>(["app", "domain", "suffix", "ip"]);
    return raw.filter(
        (x): x is HideRule =>
            !!x &&
            typeof x === "object" &&
            kinds.has((x as HideRule).kind) &&
            typeof (x as HideRule).value === "string" &&
            (x as HideRule).value !== "",
    );
}
