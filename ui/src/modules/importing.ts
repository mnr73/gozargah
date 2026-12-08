/** Pure helpers of the "paste a list" dialog. The daemon does the real parsing and validation. */
import type { Action } from "@/modules/types";

/** `""` = each line names its own destination. */
export type DestChoice = "" | "direct" | "block" | `proxy:${string}` | `profile:${string}`;

export function destToAction(c: DestChoice): Action | null {
    if (c === "") return null;
    if (c === "direct" || c === "block") return { type: c };
    if (c.startsWith("proxy:")) return { type: "proxy", proxy_id: c.slice(6) };
    return { type: "profile", profile_id: c.slice(8) };
}

/** Number of lines that carry an entry (not blank, not a comment). */
export function countEntries(text: string): number {
    return text.split("\n").filter((l) => l.split("#")[0].trim() !== "").length;
}

export const EXAMPLE = [
    "# one entry per line. # starts a comment",
    "*.example.com        # the domain and every sub-domain",
    "cdn.example.org      # exactly this name",
    "192.168.1.1          # one address",
    "10.20.0.0/16         # a range",
    "",
    "# a line can name its own destination:",
    "*.shop.ir direct",
    "ads.example.net block",
].join("\n");
