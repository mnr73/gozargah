import { describe, expect, it } from "vitest";

import {
    NO_REPLY_MS,
    broadWarning,
    bypassWarning,
    connectionJson,
    countTrouble,
    decisionReason,
    defaultParts,
    destination,
    filterConnections,
    groupByApp,
    matchesSearch,
    nameNote,
    parentDomain,
    partOptions,
    ruleSentence,
    shareRows,
    toggleScopePart,
    troubleHint,
    troubleOf,
    troubleText,
    usableParts,
    withBypass,
    withoutBypass,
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
    it("offers every part and says why one is missing", () => {
        const o = partOptions(c({ exe: null, dst_domain: null }));
        expect(o.map((x) => x.id)).toEqual(["app", "domain", "suffix", "ip", "port", "proto"]);
        expect(o.find((x) => x.id === "suffix")?.unavailable).toMatch(/No domain/);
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

describe("grouping by application", () => {
    const list = [
        c({
            id: 1,
            exe: "/usr/bin/firefox",
            bytes_up: 10,
            bytes_down: 100,
            ended_ms: null,
            action: { type: "proxy", proxy_id: "p" },
        }),
        c({
            id: 2,
            exe: "/usr/bin/code",
            bytes_up: 1,
            bytes_down: 2,
            ended_ms: 5,
            action: { type: "direct" },
        }),
        c({
            id: 3,
            exe: "/usr/bin/firefox",
            bytes_up: 5,
            bytes_down: 50,
            ended_ms: 9,
            action: { type: "block" },
        }),
        c({
            id: 4,
            exe: null,
            bytes_up: 0,
            bytes_down: 0,
            ended_ms: null,
            action: { type: "direct" },
        }),
    ];
    it("makes one group per program with totals", () => {
        const g = groupByApp(list);
        expect(g.map((x) => x.name)).toEqual(["code", "firefox", "Unknown process"]);
        const ff = g.find((x) => x.name === "firefox")!;
        expect(ff.conns.map((x) => x.id)).toEqual([1, 3]);
        expect([ff.open, ff.up, ff.down]).toEqual([1, 15, 150]);
        expect(ff.routes).toEqual({ proxy: 1, direct: 0, block: 1 });
    });
    it("keeps programs with the same name but different paths apart", () => {
        const g = groupByApp([
            c({ id: 1, exe: "/usr/bin/python3" }),
            c({ id: 2, exe: "/home/a/venv/bin/python3" }),
        ]);
        expect(g).toHaveLength(2);
        expect(g.map((x) => x.name)).toEqual(["python3", "python3"]);
        expect(g[0].key < g[1].key).toBe(true);
    });
    it("is empty for no connections and does not change its input", () => {
        expect(groupByApp([])).toEqual([]);
        const copy = JSON.stringify(list);
        groupByApp(list);
        expect(JSON.stringify(list)).toBe(copy);
    });
});

describe("sharing the row budget between groups", () => {
    it("gives every group something instead of letting the first one take it all", () => {
        // 387 / 387 / 129 / 97 connections, 300 rows to draw: the old code drew 300 / 0 / 0 / 0
        const r = shareRows([387, 387, 129, 97], [false, false, false, false], 300);
        expect(r.every((n) => n > 0)).toBe(true);
        expect(r.reduce((a, b) => a + b, 0)).toBe(300);
        expect(r[3]).toBeGreaterThanOrEqual(8);
    });
    it("never gives a group more than it has, and spends nothing on collapsed groups", () => {
        expect(shareRows([3, 500], [false, false], 100)).toEqual([3, 97]);
        // the collapsed group costs nothing; the others fill in order, each keeping at least its minimum
        expect(shareRows([50, 50, 50], [true, false, false], 60)).toEqual([0, 50, 10]);
    });
    it("shows everything when it all fits", () => {
        expect(shareRows([5, 6], [false, false], 300)).toEqual([5, 6]);
        expect(shareRows([], [], 300)).toEqual([]);
    });
    it("when even the minimum does not fit, the first groups keep their rows", () => {
        const r = shareRows([20, 20, 20], [false, false, false], 20, 8);
        expect(r.reduce((a, b) => a + b, 0)).toBe(20);
        expect(r[0]).toBe(8);
    });
});

describe("sub-domains and the missing name", () => {
    // the same vectors as parent_domain_vectors in crates/gozargah-api/src/routes.rs
    it("finds the parent name, like the daemon does", () => {
        for (const [name, want] of [
            ["example.com", "example.com"],
            ["www.example.com", "example.com"],
            ["a1b2.dns4.browserleaks.net", "browserleaks.net"],
            ["shop.example.co.uk", "example.co.uk"],
            ["example.co.uk", "example.co.uk"],
            ["localhost", "localhost"],
            ["WWW.Example.COM.", "example.com"],
        ]) {
            expect(parentDomain(name)).toBe(want);
        }
    });
    it("offers the sub-domain rule with the parent name and says it in words", () => {
        const conn = c({ dst_domain: "a1b2.dns4.browserleaks.net" });
        expect(partOptions(conn).find((x) => x.id === "suffix")?.value).toBe("*.browserleaks.net");
        expect(ruleSentence(conn, ["app", "suffix"])).toBe(
            "Every connection from firefox to browserleaks.net and every sub-domain of it.",
        );
    });
    it("explains a missing name, and stays quiet when there is one", () => {
        expect(nameNote(c({ dst_domain: null }))).toMatch(/only match its IP address/);
        expect(nameNote(c({ dst_domain: "example.com" }))).toBe("");
    });
});

describe("bypass list edits", () => {
    it("adds once and removes only that entry", () => {
        const sb = "/home/mnr/.local/share/v2rayN/bin/sing_box/sing-box";
        expect(withBypass(["/a"], sb)).toEqual(["/a", sb]);
        expect(withBypass(["/a", sb], sb)).toEqual(["/a", sb]);
        expect(withoutBypass(["/a", sb], sb)).toEqual(["/a"]);
        expect(withoutBypass(["/a"], sb)).toEqual(["/a"]);
    });
    it("warns that the bypass beats every rule and points to the right tool", () => {
        const w = bypassWarning("/usr/bin/curl");
        expect(w).toMatch(/curl will always go direct/);
        expect(w).toMatch(/Allow direct/);
    });
});

describe("ticking match parts", () => {
    it("never keeps a name and its sub-domains at the same time", () => {
        expect(toggleScopePart(["app", "domain"], "suffix")).toEqual(["app", "suffix"]);
        expect(toggleScopePart(["suffix"], "domain")).toEqual(["domain"]);
        expect(toggleScopePart(["app"], "port")).toEqual(["app", "port"]);
        expect(toggleScopePart(["app", "port"], "port")).toEqual(["app"]);
    });
});

describe("why it was decided", () => {
    const trace = (...steps: string[]) => steps.map((step) => ({ step })) as never;
    it("names the real reason in words", () => {
        expect(decisionReason(c({ trace: trace("bypass") }))).toMatch(/bypass list/);
        expect(decisionReason(c({ trace: trace("lan_bypass") }))).toMatch(/local network/);
        expect(decisionReason(c({ trace: trace("proxy_down") }))).toMatch(/proxy is down/);
        expect(decisionReason(c({ rule_id: "r7" }))).toMatch(/one of your rules/i);
        expect(decisionReason(c({ rule_id: null }))).toMatch(/default action/);
    });
});

describe("connections that are not working", () => {
    const NOW = 1_000_000;
    const T = NO_REPLY_MS;
    const tcp = (over: Partial<Connection>) =>
        c({
            proto: "tcp",
            bytes_up: 600,
            bytes_down: 0,
            started_ms: NOW - T - 1,
            ended_ms: null,
            ...over,
        });

    it("flags a TCP connection that sent something and heard nothing for long enough, while it is still open", () => {
        expect(troubleOf(tcp({}), NOW)).toBe("no_reply");
    });

    it("waits three seconds, not less: a browser drops slow connections on its own within about a second", () => {
        // the number is written out on purpose: the tests below use the constant, so they cannot catch a wrong value
        expect(NO_REPLY_MS).toBe(3000);
        expect(troubleOf(tcp({ started_ms: NOW - 1000 }), NOW)).toBeNull();
        expect(troubleOf(tcp({ started_ms: NOW - 2999 }), NOW)).toBeNull();
        expect(troubleOf(tcp({ started_ms: NOW - 3000 }), NOW)).toBe("no_reply");
    });

    it("does not flag it before the wait is over", () => {
        expect(troubleOf(tcp({ started_ms: NOW - T + 1 }), NOW)).toBeNull();
        expect(troubleOf(tcp({ started_ms: NOW - T }), NOW)).toBe("no_reply");
    });

    it("uses the time it ended, not the clock, once it is over", () => {
        const done = tcp({ started_ms: 0, ended_ms: T + 1 });
        expect(troubleOf(done, NOW * 100)).toBe("no_reply");
        const quick = tcp({ started_ms: 0, ended_ms: T - 1 });
        expect(troubleOf(quick, NOW * 100)).toBeNull();
    });

    it("does not flag a connection that got any answer", () => {
        expect(troubleOf(tcp({ bytes_down: 1 }), NOW)).toBeNull();
    });

    it("does not flag one that sent nothing (idle, or the server speaks first)", () => {
        expect(troubleOf(tcp({ bytes_up: 0 }), NOW)).toBeNull();
    });

    it("does not flag UDP: QUIC with no answer is normal, the browser falls back to TCP", () => {
        expect(troubleOf(tcp({ proto: "udp" }), NOW)).toBeNull();
    });

    it("always flags a connection the daemon could not open", () => {
        const failed = tcp({
            error: "connect to 1.2.3.4:443 timed out",
            bytes_up: 0,
            started_ms: NOW,
            ended_ms: NOW,
        });
        expect(troubleOf(failed, NOW)).toBe("connect");
        expect(troubleText(failed, NOW)).toBe("Could not connect");
    });

    it("never flags a connection a rule blocked: it has its own red badge", () => {
        const blocked = tcp({ action: { type: "block" }, error: "blocked" });
        expect(troubleOf(blocked, NOW)).toBeNull();
    });

    it("says how long it waited, and whether it is still waiting", () => {
        expect(troubleText(tcp({ started_ms: NOW - 7000 }), NOW)).toBe("No reply for 7s");
        expect(troubleText(tcp({ started_ms: NOW - 9000, ended_ms: NOW - 3000 }), NOW)).toBe(
            "No reply, gave up after 6s",
        );
        expect(troubleText(c({}), NOW)).toBe("");
    });

    it("suggests the other route than the one that failed", () => {
        const viaProxy = troubleHint(tcp({}), NOW);
        expect(viaProxy).toMatch(/another proxy, or send it directly/i);
        const direct = troubleHint(tcp({ action: { type: "direct" }, proxy_id: null }), NOW);
        expect(direct).toMatch(/send it through a proxy/i);
        expect(troubleHint(c({}), NOW)).toBe("");
    });

    it("counts them and filters on them", () => {
        const list = [
            tcp({ id: 1 }),
            tcp({ id: 2, bytes_down: 5 }),
            tcp({ id: 3, error: "refused", bytes_up: 0 }),
            tcp({ id: 4, action: { type: "block" } }),
        ];
        expect(countTrouble(list, NOW)).toBe(2);
        expect(filterConnections(list, "trouble", "", NOW).map((x) => x.id)).toEqual([1, 3]);
        expect(filterConnections(list, "all", "", NOW)).toHaveLength(4);
    });
});
