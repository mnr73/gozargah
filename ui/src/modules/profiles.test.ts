import { describe, expect, it } from "vitest";

import { actionOf, kindOf, nameError } from "./profiles";

describe("profiles", () => {
    it("builds and reads actions", () => {
        expect(actionOf("proxy", "lab")).toEqual({ type: "proxy", proxy_id: "lab" });
        expect(actionOf("direct", "lab")).toEqual({ type: "direct" });
        expect(kindOf({ type: "block" })).toBe("block");
    });
    it("rejects empty and duplicate names, ignoring case and spaces", () => {
        expect(nameError("  ", [])).not.toBe("");
        expect(nameError(" Work ", ["work"])).toContain("already");
        expect(nameError("Home", ["Work"])).toBe("");
    });
});
