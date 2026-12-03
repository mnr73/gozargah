import { describe, expect, it } from "vitest";

import {
    type DraftMatcher,
    buildMatcher,
    describeMatchers,
    matcherError,
    movePlan,
    parsePorts,
    sortedRules,
    toDraft,
} from "./rules";
import type { Matcher, Rule } from "./types";

describe("rules", () => {
    it("parses ports", () => {
        expect(parsePorts("443")).toEqual({ from: 443, to: 443 });
        expect(parsePorts(" 8000 - 8100 ")).toEqual({ from: 8000, to: 8100 });
        expect(parsePorts("0")).toBeNull();
        expect(parsePorts("70000")).toBeNull();
        expect(parsePorts("9-1")).toBeNull();
        expect(parsePorts("abc")).toBeNull();
    });

    it("validates each kind early", () => {
        const e = (kind: DraftMatcher["kind"], value: string) => matcherError({ kind, value });
        expect(e("app_name", "")).not.toBe("");
        expect(e("app_name", "curl")).toBe("");
        expect(e("domain_regex", "(")).toContain("regular");
        expect(e("domain_regex", "^a+$")).toBe("");
        expect(e("ip", "203.0.113.7")).toBe("");
        expect(e("ip", "nope")).not.toBe("");
        expect(e("cidr", "10.0.0.0/8")).toBe("");
        expect(e("cidr", "10.0.0.0")).not.toBe("");
        expect(e("port", "80-443")).toBe("");
        expect(e("protocol", "icmp")).not.toBe("");
        expect(e("unknown_process", "")).toBe("");
    });

    it("builds matchers in the API's shape and reads them back", () => {
        const cases: DraftMatcher[] = [
            { kind: "app_name", value: "firefox" },
            { kind: "domain_suffix", value: "example.com" },
            { kind: "port", value: "8000-8100" },
            { kind: "port", value: "443" },
            { kind: "protocol", value: "udp" },
            { kind: "cidr", value: "10.0.0.0/8" },
            { kind: "unknown_process", value: "" },
        ];
        for (const d of cases) expect(toDraft(buildMatcher(d))).toEqual(d);
        expect(buildMatcher({ kind: "domain_suffix", value: "*.example.com" })).toEqual({
            type: "domain_suffix",
            suffix: "example.com",
        });
        expect(buildMatcher({ kind: "port", value: "80-90" })).toEqual({
            type: "port",
            from: 80,
            to: 90,
        });
        expect(toDraft({ type: "cmdline", glob: "x" } as unknown as Matcher)).toBeNull();
    });

    it("describes matchers for the list", () => {
        expect(describeMatchers([])).toBe("Everything");
        expect(
            describeMatchers([
                { type: "app_name", name: "curl" },
                { type: "port", from: 443, to: 443 },
            ] as unknown as Matcher[]),
        ).toBe("app curl and port 443");
        expect(
            describeMatchers([{ type: "domain_suffix", suffix: "a.com" }] as unknown as Matcher[]),
        ).toBe("*.a.com");
    });

    it("plans moves: one change when there is room, a renumbering when there is not", () => {
        const r = (id: string, p: number) => ({ id, priority: p }) as Rule;
        const apply = (rules: Rule[], plan: { id: string; priority: number }[]) =>
            sortedRules(
                rules.map((x) => ({
                    ...x,
                    priority: plan.find((c) => c.id === x.id)?.priority ?? x.priority,
                })),
            ).map((x) => x.id);
        const roomy = [r("a", 0), r("b", 10), r("c", 20)];
        expect(movePlan(roomy, "c", 0)).toEqual([{ id: "c", priority: -1 }]);
        expect(movePlan(roomy, "a", 2)).toEqual([{ id: "a", priority: 21 }]);
        expect(movePlan(roomy, "c", 1)).toEqual([{ id: "c", priority: 5 }]);
        expect(movePlan([r("only", 7)], "only", 3)).toEqual([{ id: "only", priority: 0 }]);
        // every position of every rule must end up exactly there, with or without gaps
        for (const rules of [
            roomy,
            [r("a", 0), r("b", 1), r("c", 2), r("d", 3)],
            [r("a", 5), r("b", 5), r("c", 5)],
        ]) {
            for (const moved of rules) {
                for (let at = 0; at < rules.length; at++) {
                    const others = sortedRules(rules.filter((x) => x.id !== moved.id)).map(
                        (x) => x.id,
                    );
                    const want = [...others.slice(0, at), moved.id, ...others.slice(at)];
                    // ties keep FILE order, so feed the rules in the order the daemon would hold them
                    expect(apply(rules, movePlan(rules, moved.id, at))).toEqual(want);
                }
            }
        }
        expect(sortedRules([r("x", 3), r("y", 1)]).map((x) => x.id)).toEqual(["y", "x"]);
    });
});
