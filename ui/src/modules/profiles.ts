/** Pure helpers of the Profiles page. */
import type { Action, ProfileList } from "@/modules/types";

export type ActionKind = "proxy" | "direct" | "block";
export type Profile = ProfileList["profiles"][number];

/** A virtual profile is a named destination: rules point at it and one change moves them all. */
export const isVirtual = (p: Pick<Profile, "kind">): boolean => p.kind === "virtual";

/** Where rules can be sent besides a proxy, direct or block. */
export function destinations(profiles: Profile[]): { id: string; name: string; used_by: number }[] {
    return profiles
        .filter(isVirtual)
        .map((p) => ({ id: p.id, name: p.name, used_by: p.used_by ?? 0 }));
}

export function actionOf(kind: ActionKind, proxyId: string): Action {
    return kind === "proxy" ? { type: "proxy", proxy_id: proxyId } : { type: kind };
}

/** The kind of a FINAL action. A link to another profile is not final: callers keep it as it is. */
export function kindOf(a: Action): ActionKind {
    return a.type === "profile" ? "direct" : a.type;
}

export function nameError(name: string, others: string[]): string {
    const n = name.trim();
    if (!n) return "Give the profile a name";
    if (others.some((o) => o.trim().toLowerCase() === n.toLowerCase()))
        return "Another profile already has this name";
    return "";
}

/** What the user sees for "N rules use this". */
export function usedByText(n: number): string {
    return n === 0 ? "No rule uses it yet" : n === 1 ? "1 rule uses it" : `${n} rules use it`;
}

export const KIND_TEXT: Record<ActionKind, { title: string; text: string }> = {
    proxy: { title: "Send through a proxy", text: "Anything no rule matches uses this proxy" },
    direct: { title: "Connect directly", text: "Anything no rule matches goes out normally" },
    block: { title: "Block", text: "Anything no rule matches is refused (allow-list mode)" },
};
