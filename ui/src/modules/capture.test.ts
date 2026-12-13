import { describe, expect, it } from "vitest";

import { CONTAINER_MODES, captureView, containersView } from "./capture";
import type { Status } from "./types";

function status(over: {
    enabled?: boolean;
    state?: "off" | "ok" | "degraded";
    asked?: boolean;
    real?: boolean;
    redirect?: boolean;
    problem?: string | null;
}): Status {
    const security =
        over.state === "ok"
            ? { state: "ok" as const, at_ms: 1 }
            : over.state === "degraded"
              ? { state: "degraded" as const, reason: "rule missing", at_ms: 1 }
              : { state: "off" as const };
    return {
        enabled: over.enabled ?? true,
        security,
        capture_containers: over.asked ?? false,
        container_problem: over.problem ?? null,
        features: {
            container_capture: over.real ?? false,
            container_redirect: over.redirect ?? false,
        },
    } as unknown as Status;
}

describe("capture switch", () => {
    it("is off and grey when capture is off", () => {
        const v = captureView(status({ enabled: false }));
        expect([v.on, v.tone]).toEqual([false, "off"]);
    });
    it("is green only when the firewall was read back", () => {
        expect(captureView(status({ state: "ok" })).tone).toBe("ok");
        expect(captureView(status({ state: "off" })).tone).toBe("warn");
    });
    it("is red and says why when the ruleset is damaged", () => {
        const v = captureView(status({ state: "degraded" }));
        expect([v.tone, v.line]).toEqual(["bad", "rule missing"]);
    });
});

describe("containers switch", () => {
    it("is green only when the container rule is really in the firewall", () => {
        expect(containersView(status({ state: "ok", asked: true, real: true })).tone).toBe("ok");
    });
    it("does not claim success when it was asked for but the firewall lacks it", () => {
        const v = containersView(status({ state: "ok", asked: true, real: false }));
        expect([v.on, v.tone]).toEqual([true, "warn"]);
        expect(v.line).toContain("not in the firewall");
    });
    it("is red when asked for and the ruleset is degraded", () => {
        expect(containersView(status({ state: "degraded", asked: true })).tone).toBe("bad");
    });
    it("remembers the choice while capture is off, and says it will start with capture", () => {
        const v = containersView(status({ enabled: false, asked: true }));
        expect([v.on, v.tone]).toEqual([true, "off"]);
        expect(v.line).toContain("start with capture");
    });
    it("is off when not asked for", () => {
        expect(containersView(status({ state: "ok" })).on).toBe(false);
    });
});

describe("containers switch: modes and problems", () => {
    it("says plainly that redirect mode is TCP only, when it is really in the firewall", () => {
        const v = containersView(status({ state: "ok", asked: true, real: true, redirect: true }));
        expect(v.tone).toBe("ok");
        expect(v.line).toContain("TCP only");
        expect(v.line).toContain("UDP");
    });
    it("does not mention TCP-only in tproxy mode", () => {
        const v = containersView(status({ state: "ok", asked: true, real: true }));
        expect(v.line).not.toContain("TCP only");
    });
    it("is red, never green, when asked for but the machine cannot do it", () => {
        const v = containersView(
            status({ state: "ok", asked: true, real: false, problem: "cannot work here" }),
        );
        expect([v.on, v.tone]).toEqual([true, "bad"]);
        expect(v.line).toContain("Not capturing");
    });
    it("shows the problem even while capture itself is off", () => {
        const v = containersView(
            status({ enabled: false, asked: true, problem: "cannot work here" }),
        );
        expect(v.tone).toBe("bad");
    });
    it("shows no problem when container capture is not asked for", () => {
        expect(containersView(status({ state: "ok", asked: false })).tone).toBe("off");
    });
    it("explains both modes, and the TCP-only one names what is lost", () => {
        const redirect = CONTAINER_MODES.find((m) => m.value === "redirect")!;
        expect(redirect.help).toContain("UDP");
        expect(redirect.help).toContain("DNS");
        expect(CONTAINER_MODES.map((m) => m.value)).toEqual(["tproxy", "redirect"]);
    });
});
