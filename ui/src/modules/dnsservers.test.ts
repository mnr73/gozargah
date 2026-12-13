import { describe, expect, it } from "vitest";

import {
    cleanName,
    dnsMode,
    ipsError,
    isServer,
    nameError,
    serversError,
    sourceLabel,
} from "./dnsservers";
import type { Status } from "./types";

const dns = (o: Partial<Status["dns"]>): Status["dns"] =>
    ({ enabled: true, active: true, encrypt: true, upstreams: [], ...o }) as Status["dns"];

describe("names", () => {
    it("are cleaned the way the daemon cleans them", () => {
        expect(cleanName("*.API.Kavenegar.com.")).toBe("api.kavenegar.com");
        expect(cleanName(" .corp.test ")).toBe("corp.test");
        for (const bad of ["", "a..b", "-a.test", "a b.test", "a/b.test", "x".repeat(64) + ".test"])
            expect(cleanName(bad), bad).toBeNull();
        expect(nameError("")).not.toBe("");
        expect(nameError("a.test")).toBe("");
    });
});

describe("servers", () => {
    it("accept an address with an optional port, in both families", () => {
        for (const ok of ["8.8.8.8", "8.8.8.8:5353", "::1", "[::1]:5353", "2001:db8::53"])
            expect(isServer(ok), ok).toBe(true);
        for (const bad of [
            "",
            "dns.google",
            "8.8.8.8:0",
            "8.8.8.8:70000",
            "256.1.1.1",
            "1.2.3",
            "[::1]:x",
        ])
            expect(isServer(bad), bad).toBe(false);
    });
    it("name the first bad entry of a list", () => {
        expect(serversError("8.8.8.8, 1.1.1.1")).toBe("");
        expect(serversError("8.8.8.8 dns.google")).toContain("dns.google");
        expect(serversError("", true)).not.toBe("");
        expect(serversError("")).toBe("");
    });
    it("record addresses carry no port", () => {
        expect(ipsError("46.102.138.125, 2001:db8::1")).toBe("");
        expect(ipsError("46.102.138.125:53")).toContain("46.102.138.125:53");
        expect(ipsError("")).toBe("");
    });
});

describe("what the page says about the mode", () => {
    it("is green and names DoH while encrypted", () => {
        const m = dnsMode(dns({}));
        expect(m.tone).toBe("ok");
        expect(m.title).toContain("DoH");
    });
    it("is a warning that says plain text, and who is asked, when encryption is off", () => {
        const m = dnsMode(dns({ encrypt: false, upstreams: ["8.8.8.8", "1.1.1.1"] }));
        expect(m.tone).toBe("warn");
        expect(m.title).toContain("not encrypted");
        expect(m.detail).toContain("8.8.8.8, 1.1.1.1");
        expect(dnsMode(dns({ encrypt: false })).detail).toContain("system's DNS");
    });
    it("says nothing applies while DNS is set to Off, whatever else is set", () => {
        for (const encrypt of [true, false]) {
            const m = dnsMode(dns({ enabled: false, active: false, encrypt }));
            expect(m.inactive, `encrypt=${encrypt}`).toBe(true);
            expect(m.tone).toBe("warn");
            expect(m.title).toContain("Not in effect");
            expect(m.detail).toContain("set to Off");
            expect(m.fix).toBe("enable_dns");
        }
    });
    it("says nothing applies until the redirect is really in the firewall", () => {
        const waiting = dnsMode(dns({ active: false }), false);
        expect(waiting.inactive).toBe(true);
        expect(waiting.title).toContain("Waiting for capture");
        expect(waiting.fix).toBeUndefined();
        const missing = dnsMode(dns({ active: false }), true);
        expect(missing.inactive).toBe(true);
        expect(missing.title).toContain("redirect is missing");
    });
    it("is only 'in effect' when the firewall confirms it", () => {
        expect(dnsMode(dns({})).inactive).toBe(false);
        expect(dnsMode(dns({ encrypt: false })).inactive).toBe(false);
    });
    it("never shows plain text as encrypted in the query list", () => {
        expect(sourceLabel("direct").tone).toBe("warn");
        expect(sourceLabel("record").text).toBe("Your record");
        expect(sourceLabel("doh").tone).toBe("direct");
    });
});
