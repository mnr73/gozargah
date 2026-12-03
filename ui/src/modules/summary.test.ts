import { describe, expect, it } from "vitest";

import { bars, counts, mergeConnections, protection, windowed } from "./summary";
import type { Connection, Status } from "./types";

const conn = (id: number, type: "proxy" | "direct" | "block", ended = false) =>
    ({
        id,
        action: type === "proxy" ? { type, proxy_id: "p" } : { type },
        ended_ms: ended ? 1 : null,
    }) as unknown as Connection;

const status = (
    state: Status["security"],
    f: Partial<Status["features"]> = {},
    ipv6: Status["ipv6"] = "block",
) =>
    ({
        security: state,
        ipv6,
        leak_tests: [],
        features: { kill_switch: true, ipv6_block: true, dns_redirect: true, ...f },
    }) as unknown as Status;

describe("summary", () => {
    it("counts only open connections by route", () => {
        const c = counts([
            conn(1, "proxy"),
            conn(2, "proxy"),
            conn(3, "direct"),
            conn(4, "block"),
            conn(5, "proxy", true),
        ]);
        expect(c).toEqual({ active: 4, proxy: 2, direct: 1, block: 1 });
    });

    it("is green ONLY when the daemon verified the firewall", () => {
        expect(protection(status({ state: "ok", at_ms: 1 })).tone).toBe("ok");
        expect(protection(status({ state: "off" })).tone).toBe("off");
        const d = protection(status({ state: "degraded", reason: "rule missing", at_ms: 1 }));
        expect(d.tone).toBe("bad");
        expect(d.detail).toBe("rule missing");
    });

    it("never claims a protection that the ruleset does not have", () => {
        const p = protection(
            status(
                { state: "ok", at_ms: 1 },
                { kill_switch: false, ipv6_block: false, dns_redirect: false },
            ),
        );
        expect(p.detail).toContain("Kill switch off");
        expect(p.detail).toContain("IPv6 block missing");
        expect(p.detail).toContain("DNS not intercepted");
        expect(p.items.map((i) => i.on)).toEqual([false, false, false]);
        expect(
            protection(status({ state: "ok", at_ms: 1 }, { ipv6_block: false }, "pass")).detail,
        ).toContain("IPv6 not managed");
    });

    it("bars are padded to n and scaled to the busiest sample", () => {
        const b = bars(
            [
                { up: 10, down: 90 },
                { up: 0, down: 50 },
            ],
            4,
        );
        expect(b).toHaveLength(4);
        expect(b[0]).toEqual({ up: 0, down: 0 });
        expect(b[2].down).toBe(90);
        expect(b[3].down).toBe(50);
        expect(bars([], 3).every((x) => x.up === 0 && x.down === 0)).toBe(true);
    });
});

describe("windowed history", () => {
    it("keeps the newest rows and every open connection, however old", () => {
        // newest first: ids 10..1; id 2 is an old connection that is still open
        const list = Array.from({ length: 10 }, (_, i) => conn(10 - i, "direct", 10 - i !== 2));
        const w = windowed(list, 3);
        expect(w.map((c) => c.id)).toEqual([10, 9, 8, 2]);
        expect(counts(w).active).toBe(1);
        expect(windowed(list, 20)).toBe(list);
    });
    it("merges recent and open lists without duplicates, newest first", () => {
        const recent = [conn(9, "direct", true), conn(8, "direct", true)];
        const open = [conn(8, "direct", true), conn(2, "proxy")];
        expect(mergeConnections(recent, open).map((c) => c.id)).toEqual([9, 8, 2]);
    });
});
