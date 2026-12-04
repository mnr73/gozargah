import { describe, expect, it } from "vitest";

import {
    broadWarning,
    connectionJson,
    defaultParts,
    destination,
    filterConnections,
    matchesSearch,
    partOptions,
    ruleSentence,
    usableParts,
} from "./traffic";
import type { Connection } from "./types";

const c = (over: Partial<Connection>): Connection =>
    ({
        id: 1,
        pid: 42,
        exe: "/usr/bin/firefox",
        src: "10.0.0.1:1",
        dst_ip: "93.184.216.34",
        dst_domain: "example.com",
        dst_port: 443,
        proto: "tcp",
        action: { type: "proxy", proxy_id: "lab" },
        rule_id: "r1",
        proxy_id: "lab",
        bytes_up: 1,
        bytes_down: 2,
        started_ms: 0,
        ended_ms: null,
        trace: [],
        ...over,
    }) as Connection;

describe("traffic", () => {
    it("searches app, name, address, port and rule; all words must match", () => {
        const x = c({});
        expect(matchesSearch(x, "")).toBe(true);
        expect(matchesSearch(x, "firefox")).toBe(true);
        expect(matchesSearch(x, "FIREFOX example")).toBe(true);
        expect(matchesSearch(x, "93.184")).toBe(true);
        expect(matchesSearch(x, "443 tcp")).toBe(true);
        expect(matchesSearch(x, "r1")).toBe(true);
        expect(matchesSearch(x, "firefox nothing")).toBe(false);
    });
    it("filters by route", () => {
        const list = [
            c({ id: 1 }),
            c({ id: 2, action: { type: "direct" } }),
            c({ id: 3, action: { type: "block" } }),
        ];
        expect(filterConnections(list, "all", "").length).toBe(3);
        expect(filterConnections(list, "proxy", "").map((x) => x.id)).toEqual([1]);
        expect(filterConnections(list, "block", "").map((x) => x.id)).toEqual([3]);
        expect(filterConnections(list, "direct", "firefox").map((x) => x.id)).toEqual([2]);
    });
    it("destination falls back to the address; json drops the trace", () => {
        expect(destination(c({ dst_domain: null }))).toBe("93.184.216.34");
        expect(connectionJson(c({ trace: [{ step: "default_action" }] as never }))).not.toContain(
            "trace",
        );
    });
});

describe("choosing what a rule matches", () => {
    it("offers all five parts and says why one is missing", () => {
        const o = partOptions(c({ exe: null, dst_domain: null }));
        expect(o.map((x) => x.id)).toEqual(["app", "domain", "ip", "port", "proto"]);
        expect(o.find((x) => x.id === "app")?.unavailable).toMatch(/no known application/);
        expect(o.find((x) => x.id === "domain")?.unavailable).toMatch(/No domain/);
        expect(o.find((x) => x.id === "ip")?.unavailable).toBeUndefined();
        const full = partOptions(c({ dst_port: 8443, proto: "udp" }));
        expect(full.find((x) => x.id === "port")?.value).toBe("8443");
        expect(full.find((x) => x.id === "proto")?.value).toBe("UDP");
    });
    it("starts from the old behaviour: the application and where it went", () => {
        expect(defaultParts(c({}))).toEqual(["app", "domain"]);
        expect(defaultParts(c({ dst_domain: null }))).toEqual(["app", "ip"]);
        expect(defaultParts(c({ exe: null, dst_domain: null }))).toEqual(["ip"]);
    });
    it("drops parts that this connection does not have", () => {
        expect(usableParts(c({ exe: null }), ["app", "domain", "port"])).toEqual([
            "domain",
            "port",
        ]);
    });
    it("describes the rule in words, joining parts with and", () => {
        expect(ruleSentence(c({}), ["app", "domain"])).toBe(
            "Every connection from firefox to example.com.",
        );
        expect(ruleSentence(c({}), ["domain"])).toBe(
            "Every connection from any application to example.com.",
        );
        expect(ruleSentence(c({}), ["app", "domain", "ip"])).toBe(
            "Every connection from firefox to example.com and 93.184.216.34.",
        );
        expect(ruleSentence(c({ dst_port: 443, proto: "tcp" }), ["app", "port", "proto"])).toBe(
            "Every connection from firefox on port 443, TCP.",
        );
        expect(ruleSentence(c({}), [])).toMatch(/at least one/);
        expect(ruleSentence(c({ exe: null }), ["app"])).toMatch(/at least one/);
    });
    it("warns when only port or protocol is chosen", () => {
        expect(broadWarning(c({}), ["port"])).toMatch(/every program/);
        expect(broadWarning(c({}), ["proto", "port"])).toMatch(/every program/);
        expect(broadWarning(c({}), ["app", "port"])).toBe("");
        expect(broadWarning(c({}), [])).toBe("");
    });
});
