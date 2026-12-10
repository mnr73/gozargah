/** Pure helpers of "Export / Import a profile". The daemon does the real checking; this reads a file and words the plan. */
import type { ProxyStatus } from "@/modules/types";

export interface BundleProxy {
    name: string;
    kind: string;
    host: string;
    port: number;
    has_auth?: boolean;
}

export interface Bundle {
    format: string;
    version: number;
    profile: { name: string; rules: unknown[] };
    depends_on?: { name: string; rules?: unknown[] }[];
    proxies?: BundleProxy[];
}

/** One line of the plan the daemon returns for each proxy of the file. */
export interface PlanProxy {
    name_in_file: string;
    kind: string;
    host: string;
    port: number;
    has_auth: boolean;
    result: "existing" | "create";
    id?: string;
    name?: string;
    same_address?: boolean;
    as_name?: string;
}

export interface Report {
    dry_run: boolean;
    profile_id: string | null;
    profile_name: string;
    rules: number;
    proxies: PlanProxy[];
    new_profiles: string[];
    reused_profiles: string[];
    warnings: string[];
}

/** The choice that leaves the decision to the daemon: it looks for a proxy with the same name and address. */
export const AUTO = "auto";

export type Mapping = { type: "existing"; id: string } | { type: "create" };

/** Read a profile file. Throws an Error whose message is meant for the person. */
export function parseBundle(text: string): Bundle {
    let v: unknown;
    try {
        v = JSON.parse(text);
    } catch {
        throw new Error("This is not a Gozargah profile file (it is not JSON).");
    }
    const b = v as Partial<Bundle> | null;
    if (!b || b.format !== "gozargah-profile" || !b.profile || typeof b.profile.name !== "string")
        throw new Error("This is not a Gozargah profile file.");
    return b as Bundle;
}

/** "Work" -> "work.json": a name that is safe as a file name on every system. */
export function fileNameFor(profileName: string): string {
    const base = profileName
        .trim()
        .toLowerCase()
        .replace(/[^\p{L}\p{N}]+/gu, "-")
        .replace(/^-+|-+$/g, "");
    return `${base || "profile"}.json`;
}

/**
 * The choice offered for each proxy of the file: the local proxy the daemon would pick, then every other local
 * proxy, then "add it". `current` is what the person chose (or `undefined` = leave it to the daemon).
 */
export function proxyChoices(
    local: ProxyStatus[],
    f: BundleProxy,
): { value: string; label: string }[] {
    return [
        { value: AUTO, label: "Match automatically" },
        ...local.map((p) => ({
            value: `existing:${p.proxy.id}`,
            label: `Use ${p.proxy.name} (${p.proxy.host}:${p.proxy.port})`,
        })),
        { value: "create", label: `Add ${f.name} (${f.host}:${f.port})` },
    ];
}

/** Turn the choices of the form into the `mapping` the daemon takes. "auto" and anything unset is left out. */
export function toMapping(choices: Record<string, string>): Record<string, Mapping> {
    const out: Record<string, Mapping> = {};
    for (const [name, v] of Object.entries(choices)) {
        if (v === "create") out[name] = { type: "create" };
        else if (v.startsWith("existing:")) out[name] = { type: "existing", id: v.slice(9) };
    }
    return out;
}

/** One sentence for a line of the plan. */
export function planText(p: PlanProxy): string {
    if (p.result === "create")
        return p.as_name && p.as_name !== p.name_in_file
            ? `Will be added as “${p.as_name}” (a proxy with that name exists)`
            : "Will be added";
    return p.same_address ? `Uses your “${p.name}”` : `Uses your “${p.name}” (another address)`;
}
