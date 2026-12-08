import { describe, expect, it } from "vitest";

import {
    addHide,
    cleanRules,
    hideOptions,
    isHidden,
    matchesHide,
    removeHide,
} from "@/modules/hidden";
import type { Connection } from "@/modules/types";

const conn = (o: Partial<Connection>): Connection =>
    ({
        id: 1,
        exe: "/opt/v2rayN/bin/sing-box",
        dst_domain: "m9i.ir",
        dst_ip: "1.2.3.4",
        dst_port: 443,
        proto: "tcp",
        action: { type: "direct" },
        ...o,
    }) as Connection;

describe("hiding", () => {
    it("hides by the program name the list shows, whatever its path", () => {
        const r = { kind: "app", value: "sing-box" } as const;
        expect(matchesHide(conn({}), r)).toBe(true);
        expect(matchesHide(conn({ exe: "/usr/bin/sing-box" }), r)).toBe(true);
        expect(matchesHide(conn({ exe: "/usr/bin/sing-box-extra" }), r)).toBe(false);
        expect(matchesHide(conn({ exe: null }), r)).toBe(false);
    });

    it("a domain rule covers sub-domains but not look-alikes", () => {
        const r = { kind: "suffix", value: "example.com" } as const;
        expect(matchesHide(conn({ dst_domain: "example.com" }), r)).toBe(true);
        expect(matchesHide(conn({ dst_domain: "a.b.Example.com." }), r)).toBe(true);
        expect(matchesHide(conn({ dst_domain: "badexample.com" }), r)).toBe(false);
        expect(matchesHide(conn({ dst_domain: "example.com.evil.io" }), r)).toBe(false);
        expect(matchesHide(conn({ dst_domain: null }), r)).toBe(false);
    });

    it("an exact domain rule does not cover its sub-domains", () => {
        const r = { kind: "domain", value: "a.example.com" } as const;
        expect(matchesHide(conn({ dst_domain: "a.example.com" }), r)).toBe(true);
        expect(matchesHide(conn({ dst_domain: "b.a.example.com" }), r)).toBe(false);
    });

    it("hides by IP", () => {
        const r = { kind: "ip", value: "1.2.3.4" } as const;
        expect(matchesHide(conn({}), r)).toBe(true);
        expect(matchesHide(conn({ dst_ip: "1.2.3.5" }), r)).toBe(false);
    });

    it("a connection is hidden when ANY rule matches; no rules hide nothing", () => {
        expect(isHidden(conn({}), [])).toBe(false);
        expect(
            isHidden(conn({}), [
                { kind: "ip", value: "9.9.9.9" },
                { kind: "suffix", value: "m9i.ir" },
            ]),
        ).toBe(true);
    });

    it("add is idempotent and remove undoes it (unhide)", () => {
        const a = { kind: "ip", value: "1.1.1.1" } as const;
        const once = addHide([], a);
        expect(addHide(once, a)).toHaveLength(1);
        expect(removeHide(once, a)).toEqual([]);
        expect(removeHide(once, { kind: "ip", value: "2.2.2.2" })).toHaveLength(1);
    });

    it("offers only the parts a connection has", () => {
        const kinds = (c: Connection) => hideOptions(c).map((o) => o.kind);
        expect(kinds(conn({ dst_domain: "a.b.example.com" }))).toEqual([
            "app",
            "suffix",
            "domain",
            "ip",
        ]);
        expect(kinds(conn({ dst_domain: "example.com" }))).toEqual(["app", "suffix", "ip"]);
        expect(kinds(conn({ exe: null, dst_domain: null }))).toEqual(["ip"]);
    });

    it("keeps only valid saved rules", () => {
        expect(cleanRules("x")).toEqual([]);
        expect(
            cleanRules([
                { kind: "ip", value: "1.1.1.1" },
                { kind: "bogus", value: "x" },
                { kind: "app", value: "" },
                null,
            ]),
        ).toEqual([{ kind: "ip", value: "1.1.1.1" }]);
    });
});
