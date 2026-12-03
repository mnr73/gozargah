import { describe, expect, it } from "vitest";

import { connectionJson, destination, filterConnections, matchesSearch } from "./traffic";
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
