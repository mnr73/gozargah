import { describe, expect, it } from "vitest";

import {
    AUTO,
    type PlanProxy,
    fileNameFor,
    parseBundle,
    planText,
    proxyChoices,
    toMapping,
} from "@/modules/profileFile";
import type { ProxyStatus } from "@/modules/types";

const good = JSON.stringify({
    format: "gozargah-profile",
    version: 1,
    profile: { name: "Work", rules: [] },
});

describe("reading a profile file", () => {
    it("accepts a real one", () => {
        expect(parseBundle(good).profile.name).toBe("Work");
    });

    it("refuses anything else in words a person can read", () => {
        expect(() => parseBundle("{nope")).toThrow(/not a Gozargah profile file/);
        expect(() => parseBundle("[]")).toThrow(/not a Gozargah profile file/);
        expect(() =>
            parseBundle(JSON.stringify({ format: "other", profile: { name: "x" } })),
        ).toThrow(/not a Gozargah profile file/);
        expect(() => parseBundle(JSON.stringify({ format: "gozargah-profile" }))).toThrow(
            /not a Gozargah profile file/,
        );
    });
});

describe("the file name", () => {
    it("is safe on every system and keeps non-Latin names", () => {
        expect(fileNameFor("Work")).toBe("work.json");
        expect(fileNameFor("  My / Office: 2  ")).toBe("my-office-2.json");
        expect(fileNameFor("دفتر")).toBe("دفتر.json");
        expect(fileNameFor("///")).toBe("profile.json");
    });
});

const local = [
    { proxy: { id: "p1", name: "v2rayN", host: "127.0.0.1", port: 10808 } },
] as unknown as ProxyStatus[];

describe("choosing a proxy for each proxy of the file", () => {
    it("offers to let the daemon decide, every local proxy, or to add it", () => {
        const o = proxyChoices(local, { name: "Work", kind: "http", host: "10.0.0.9", port: 3128 });
        expect(o.map((x) => x.value)).toEqual([AUTO, "existing:p1", "create"]);
        expect(o[1].label).toBe("Use v2rayN (127.0.0.1:10808)");
        expect(o[2].label).toBe("Add Work (10.0.0.9:3128)");
    });

    it("leaves out the ones the person did not touch", () => {
        expect(toMapping({ a: AUTO, z: "", b: "create", c: "existing:p1" })).toEqual({
            b: { type: "create" },
            c: { type: "existing", id: "p1" },
        });
    });
});

describe("words for the plan", () => {
    const base = {
        name_in_file: "Work",
        kind: "http",
        host: "h",
        port: 1,
        has_auth: false,
    } as PlanProxy;

    it("says what will happen to each proxy", () => {
        expect(planText({ ...base, result: "create", as_name: "Work" })).toBe("Will be added");
        expect(planText({ ...base, result: "create", as_name: "Work (2)" })).toContain("Work (2)");
        expect(planText({ ...base, result: "existing", name: "v2rayN", same_address: true })).toBe(
            "Uses your “v2rayN”",
        );
        expect(
            planText({ ...base, result: "existing", name: "v2rayN", same_address: false }),
        ).toContain("another address");
    });
});
