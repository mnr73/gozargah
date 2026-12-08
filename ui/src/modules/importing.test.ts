import { describe, expect, it } from "vitest";

import { EXAMPLE, countEntries, destToAction } from "@/modules/importing";

describe("destToAction", () => {
    it("maps each choice to the action the daemon expects", () => {
        expect(destToAction("")).toBeNull();
        expect(destToAction("direct")).toEqual({ type: "direct" });
        expect(destToAction("block")).toEqual({ type: "block" });
        expect(destToAction("proxy:p1")).toEqual({ type: "proxy", proxy_id: "p1" });
        expect(destToAction("profile:abroad")).toEqual({ type: "profile", profile_id: "abroad" });
    });
});

describe("countEntries", () => {
    it("skips blank lines and comments, keeps entries with a trailing comment", () => {
        expect(countEntries("")).toBe(0);
        expect(countEntries("# x\n\n   \n")).toBe(0);
        expect(countEntries("a.com\n*.b.com # c\n  \n10.0.0.0/8")).toBe(3);
    });
    it("counts the example the dialog shows", () => {
        expect(countEntries(EXAMPLE)).toBe(6);
    });
});
