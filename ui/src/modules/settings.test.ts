import { describe, expect, it } from "vitest";

import {
    bypassError,
    codeError,
    groupSecret,
    parseBypass,
    passwordError,
    portError,
} from "./settings";

describe("settings", () => {
    it("validates ports", () => {
        expect(portError("7890")).toBe("");
        expect(portError("80")).not.toBe("");
        expect(portError("70000")).not.toBe("");
        expect(portError("abc")).not.toBe("");
    });
    it("parses the bypass list and rejects relative names", () => {
        expect(parseBypass(" /usr/bin/a \n\n*/b\n/usr/bin/a")).toEqual(["/usr/bin/a", "*/b"]);
        expect(bypassError(["/usr/bin/a", "*/b"])).toBe("");
        expect(bypassError(["sing-box"])).toContain("sing-box");
    });
    it("checks passwords and codes", () => {
        expect(passwordError("short", "short")).not.toBe("");
        expect(passwordError("long-enough-1", "different-1")).not.toBe("");
        expect(passwordError("long-enough-1", "long-enough-1")).toBe("");
        expect(codeError("123456")).toBe("");
        expect(codeError("12345")).not.toBe("");
    });
    it("groups a secret", () => {
        expect(groupSecret("ABCDEFGHIJ")).toBe("ABCD EFGH IJ");
    });
});
