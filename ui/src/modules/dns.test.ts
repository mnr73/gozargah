import { describe, expect, it } from "vitest";

import {
    bootstrapError,
    bootstrapList,
    checks,
    customUrlError,
    dnsBadge,
    dnsState,
    leakSummary,
    parseRoute,
    qtypeName,
    routeValue,
} from "./dns";
import type { Features, LeakTest } from "./types";

describe("dns", () => {
    it("round-trips the route", () => {
        for (const v of ["auto", "direct", "proxy:lab"]) expect(routeValue(parseRoute(v))).toBe(v);
        expect(routeValue(undefined)).toBe("auto");
    });
    it("validates a custom DoH url", () => {
        expect(customUrlError("")).not.toBe("");
        expect(customUrlError("http://x.test/dns-query")).toContain("https");
        expect(customUrlError("not a url")).not.toBe("");
        expect(customUrlError("https://doh.lab.test/dns-query")).toBe("");
    });
    it("validates bootstrap addresses", () => {
        expect(bootstrapList("1.1.1.1, 9.9.9.9  2606:4700::1111")).toHaveLength(3);
        expect(bootstrapError("1.1.1.1, 9.9.9.9")).toBe("");
        expect(bootstrapError("1.1.1.1, dns.google")).toContain("dns.google");
        expect(bootstrapError("")).toBe("");
    });
    it("names query types", () => {
        expect(qtypeName(1)).toBe("A");
        expect(qtypeName(28)).toBe("AAAA");
        expect(qtypeName(999)).toBe("999");
    });
    it("reports what the firewall holds, with packet counts", () => {
        const f = {
            dns_redirect: true,
            dns_leak_guard: true,
            dot_block: true,
            doh_block: false,
            kill_switch: false,
            ipv6_block: true,
            dns_leak_packets: 3,
            ipv6_block_packets: 0,
            ks_packets: 0,
        } as Features;
        const c = checks(f);
        expect(c.map((x) => x.active)).toEqual([true, true, true, false, true, false]);
        expect(c.find((x) => x.id === "dns_leak_guard")?.packets).toBe(3);
    });
    it("counts leak test outcomes", () => {
        const t = (outcome: LeakTest["outcome"]) =>
            ({ kind: "x", outcome, detail: "", at_ms: 0 }) as LeakTest;
        expect(leakSummary([t("pass"), t("pass"), t("unknown"), t("fail")])).toEqual({
            pass: 2,
            fail: 1,
            unknown: 1,
        });
    });
});

describe("DNS protection state", () => {
    it("is active only when it was read back from the firewall", () => {
        expect(dnsState({ enabled: true, active: true }, true).tone).toBe("ok");
        expect(dnsState({ enabled: true, active: false }, false).text).toMatch(
            /starts with capture/,
        );
        expect(dnsState({ enabled: true, active: false }, true).text).toMatch(
            /redirect is missing/,
        );
        expect(dnsState({ enabled: false, active: false }, true).tone).toBe("off");
    });
    it("never shows the setting as protection while capture is off", () => {
        expect(dnsBadge({ enabled: true, active: false })).toEqual({
            tone: "warn",
            text: "Waiting for capture",
        });
        expect(dnsBadge({ enabled: true, active: true }).text).toBe("DoH");
        expect(dnsBadge({ enabled: false, active: false }).text).toBe("Not intercepted");
    });
});
