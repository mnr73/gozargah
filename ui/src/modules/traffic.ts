/** Pure helpers of the Traffic Monitor: filtering, search, and the text of the "Why" panel. */
import { exeName } from "@/modules/format";
import { type Route, routeOf } from "@/modules/summary";
import type { Connection } from "@/modules/types";

export type RouteFilter = "all" | Route;

export function matchesFilter(c: Connection, f: RouteFilter): boolean {
    return f === "all" || routeOf(c) === f;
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

export function filterConnections(list: Connection[], f: RouteFilter, q: string): Connection[] {
    return list.filter((c) => matchesFilter(c, f) && matchesSearch(c, q));
}

/** `as JSON` copy of a connection, without the noisy trace. */
export function connectionJson(c: Connection): string {
    return JSON.stringify({ ...c, trace: undefined }, null, 2);
}

export type MatchPart = "app" | "domain" | "ip" | "port" | "proto";

export interface PartOption {
    id: MatchPart;
    label: string;
    /** The value of THIS connection that the rule would match, shown on the chip. */
    value: string;
    /** Why a part cannot be chosen (no known application, no domain seen). Disabled chips show it. */
    unavailable?: string;
}

/** Everything a rule could be built on for this connection, in the order the chips are shown. */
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
    if (chosen.has("ip")) where.push(c.dst_ip);
    const dest = where.length ? ` to ${where.join(" and ")}` : "";
    const extra: string[] = [];
    if (chosen.has("port")) extra.push(`port ${c.dst_port}`);
    if (chosen.has("proto")) extra.push(c.proto.toUpperCase());
    const tail = extra.length ? ` on ${extra.join(", ")}` : "";
    // the daemon needs every chosen part to hold, so the parts are joined with "and", never "or"
    return `${who}${dest}${tail}.`;
}

/** A rule on only the port or only the protocol catches a lot of unrelated traffic: warn before it is created. */
export function broadWarning(c: Connection, parts: MatchPart[]): string {
    const chosen = new Set(usableParts(c, parts));
    if (chosen.size && !chosen.has("app") && !chosen.has("domain") && !chosen.has("ip")) {
        return "This catches every program on this computer that uses it. It is rarely what you want.";
    }
    return "";
}
