/**
 * Names for the things the daemon only knows by id. The ids (`pmx7xker3`, `rmxa1geax`) are random; showing them to a
 * person means nothing, so every screen goes through here and shows a name, with the id only as a last resort.
 */
import type { Action, ProfileList, ProxyStatus, Rule } from "@/modules/types";

export interface Lookup {
    proxies: ProxyStatus[];
    profiles: ProfileList["profiles"];
    /** All rules of the active profile, in priority order. */
    rules: Pick<Rule, "id" | "note">[];
}

export const EMPTY: Lookup = { proxies: [], profiles: [], rules: [] };

/** The proxy's name, or its id when it is no longer known (deleted, or not loaded yet). */
export function proxyName(l: Lookup, id: string): string {
    return l.proxies.find((p) => p.proxy.id === id)?.proxy.name ?? id;
}

export function profileName(l: Lookup, id: string): string {
    return l.profiles.find((p) => p.id === id)?.name ?? id;
}

/**
 * A rule by what a person can recognise: its note, otherwise its place in the list ("Rule 3"). The id is not shown:
 * it is only the key the daemon uses.
 */
export function ruleName(l: Lookup, id: string): string {
    const i = l.rules.findIndex((r) => r.id === id);
    if (i < 0) return "A rule that no longer exists";
    const note = l.rules[i].note?.trim();
    return note ? note : `Rule ${i + 1}`;
}

/** "Via v2rayN", "To Abroad", "Direct", "Blocked". */
export function actionText(l: Lookup, a: Action): string {
    return a.type === "proxy"
        ? `Via ${proxyName(l, a.proxy_id)}`
        : a.type === "profile"
          ? `To ${profileName(l, a.profile_id)}`
          : a.type === "direct"
            ? "Direct"
            : "Blocked";
}
