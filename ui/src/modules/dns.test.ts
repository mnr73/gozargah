import { describe, expect, it } from "vitest";

import {
    bootstrapError,
    bootstrapList,
    checks,
    customUrlError,
    dnsBadge,
    dnsModeOf,
    dnsModePatch,
    dnsState,
    fallbackChain,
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
        expect(dnsBadge({ enabled: false, active: false }).text).toBe("Not handled");
    });
});

describe("the state line never calls plain text protection", () => {
    it("is green only for encrypted answers", () => {
        const enc = dnsState({ enabled: true, active: true, encrypt: true }, true);
        expect(enc.tone).toBe("ok");
        expect(enc.text).toContain("encrypted");
        // an old daemon that does not send the field keeps meaning DoH
        expect(dnsState({ enabled: true, active: true }, true).tone).toBe("ok");
    });
    it("is a warning, in words, when the firewall confirms plain text", () => {
        const plain = dnsState({ enabled: true, active: true, encrypt: false }, true);
        expect(plain.tone).toBe("warn");
        expect(plain.text).toContain("plain text");
        expect(plain.text).toContain("nothing is encrypted");
        expect(plain.text).not.toMatch(/^Active/);
    });
});

describe("DNS mode", () => {
    it("is one choice that names the combination, in both directions", () => {
        expect(dnsModeOf({ enabled: false, encrypt: true })).toBe("off");
        expect(dnsModeOf({ enabled: false, encrypt: false })).toBe("off");
        expect(dnsModeOf({ enabled: true, encrypt: true })).toBe("encrypted");
        expect(dnsModeOf({ enabled: true, encrypt: false })).toBe("plain");
        expect(dnsModeOf({ enabled: true })).toBe("encrypted"); // an old daemon without the field keeps DoH
        for (const m of ["off", "encrypted", "plain"] as const) {
            const p = dnsModePatch(m);
            expect(dnsModeOf({ enabled: p.dns_enabled, encrypt: p.dns_encrypt ?? true })).toBe(m);
        }
    });
    it("turning DNS off keeps the encrypt choice, so turning it on again restores it", () => {
        expect(dnsModePatch("off")).toEqual({ dns_enabled: false });
    });
    it("never calls plain text DoH on the badge", () => {
        expect(dnsBadge({ enabled: true, active: true, encrypt: false })).toEqual({
            tone: "warn",
            text: "Plain text",
        });
        expect(dnsBadge({ enabled: true, active: true, encrypt: true }).text).toBe("DoH");
        expect(dnsBadge({ enabled: true, active: true }).text).toBe("DoH");
    });
});

describe("the fallback chain text", () => {
    it("says plainly that nothing leaks when both steps are off", () => {
        const c = fallbackChain({ plain: false, system: false, hasServers: true });
        expect(c.tone).toBe("ok");
        expect(c.outcome).toContain("Nothing is ever sent in plain text");
    });
    it("lists the steps in the order they are tried, naming only the ones that are on", () => {
        const both = fallbackChain({ plain: true, system: true, hasServers: true });
        expect(both.tone).toBe("warn");
        expect(both.outcome.indexOf("your servers")).toBeGreaterThan(-1);
        expect(both.outcome.indexOf("your servers")).toBeLessThan(both.outcome.indexOf("system"));
        const sysOnly = fallbackChain({ plain: false, system: true, hasServers: true });
        expect(sysOnly.outcome).not.toContain("your servers");
        expect(sysOnly.outcome).toContain("system");
        const mine = fallbackChain({ plain: true, system: false, hasServers: true });
        expect(mine.outcome).not.toContain("system");
    });
    it("names the program's own resolver when no server is listed (the older meaning)", () => {
        const c = fallbackChain({ plain: true, system: false, hasServers: false });
        expect(c.outcome).toContain("resolver each program asked");
    });
});
