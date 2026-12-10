import { describe, expect, it } from "vitest";

import { type Lookup, actionText, profileName, proxyName, ruleName } from "@/modules/names";
import type { ProfileList, ProxyStatus } from "@/modules/types";

const l: Lookup = {
    proxies: [{ proxy: { id: "pmx7xker3", name: "v2rayN" } }] as unknown as ProxyStatus[],
    profiles: [{ id: "fabroad", name: "Abroad" }] as unknown as ProfileList["profiles"],
    rules: [
        { id: "rmxa1geax", note: "work VPN only" },
        { id: "rmxa5gen4", note: null },
        { id: "rmxa5hhxn", note: "   " },
    ],
};

describe("names instead of ids", () => {
    it("shows a proxy by its name", () => {
        expect(proxyName(l, "pmx7xker3")).toBe("v2rayN");
    });

    it("falls back to the id only when the proxy is gone", () => {
        expect(proxyName(l, "pgone")).toBe("pgone");
        expect(profileName(l, "nope")).toBe("nope");
    });

    it("names a rule by its note, otherwise by its place in the list", () => {
        expect(ruleName(l, "rmxa1geax")).toBe("work VPN only");
        expect(ruleName(l, "rmxa5gen4")).toBe("Rule 2");
        expect(ruleName(l, "rmxa5hhxn")).toBe("Rule 3");
    });

    it("never prints a rule id", () => {
        for (const r of l.rules) expect(ruleName(l, r.id)).not.toContain(r.id);
        expect(ruleName(l, "rdeleted")).toBe("A rule that no longer exists");
    });

    it("writes every kind of action in words", () => {
        expect(actionText(l, { type: "proxy", proxy_id: "pmx7xker3" })).toBe("Via v2rayN");
        expect(actionText(l, { type: "profile", profile_id: "fabroad" })).toBe("To Abroad");
        expect(actionText(l, { type: "direct" })).toBe("Direct");
        expect(actionText(l, { type: "block" })).toBe("Blocked");
    });
});
