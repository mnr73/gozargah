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
