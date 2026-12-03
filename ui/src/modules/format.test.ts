import { describe, expect, it } from "vitest";

import { ago, bytes, duration, exeName, initials, plural } from "./format";

describe("format", () => {
    it("bytes", () => {
        expect(bytes(null)).toBe("-");
        expect(bytes(512)).toBe("512 B");
        expect(bytes(1536)).toBe("1.50 KB");
        expect(bytes(1.84 * 1024 ** 3)).toBe("1.84 GB");
        expect(bytes(212 * 1024 ** 2)).toBe("212 MB");
    });
    it("duration", () => {
        expect(duration(4_000)).toBe("4s");
        expect(duration(125_000)).toBe("2m 05s");
        expect(duration(3_900_000)).toBe("1h 05m");
        expect(duration(-5)).toBe("0s");
    });
    it("ago", () => {
        expect(ago(1000, 2000)).toBe("just now");
        expect(ago(0, 90_000)).toBe("1m ago");
    });
    it("names", () => {
        expect(exeName("/usr/bin/firefox")).toBe("firefox");
        expect(exeName(null)).toBe("unknown");
        expect(initials("Visual Studio Code")).toBe("VS");
        expect(initials("curl")).toBe("CU");
        expect(initials("---")).toBe("?");
        expect(plural(1, "rule")).toBe("1 rule");
        expect(plural(1284, "query", "queries")).toBe("1,284 queries");
    });
});
