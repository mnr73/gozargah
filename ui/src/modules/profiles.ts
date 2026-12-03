/** Pure helpers of the Profiles page. */
import type { Action } from "@/modules/types";

export type ActionKind = "proxy" | "direct" | "block";

export function actionOf(kind: ActionKind, proxyId: string): Action {
    return kind === "proxy" ? { type: "proxy", proxy_id: proxyId } : { type: kind };
}

export function kindOf(a: Action): ActionKind {
    return a.type;
}

export function nameError(name: string, others: string[]): string {
    const n = name.trim();
    if (!n) return "Give the profile a name";
    if (others.some((o) => o.trim().toLowerCase() === n.toLowerCase()))
        return "Another profile already has this name";
    return "";
}

export const KIND_TEXT: Record<ActionKind, { title: string; text: string }> = {
    proxy: { title: "Send through a proxy", text: "Anything no rule matches uses this proxy" },
    direct: { title: "Connect directly", text: "Anything no rule matches goes out normally" },
    block: { title: "Block", text: "Anything no rule matches is refused (allow-list mode)" },
};
