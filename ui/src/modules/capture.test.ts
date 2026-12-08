import { describe, expect, it } from "vitest";

import { captureView, containersView } from "./capture";
import type { Status } from "./types";

function status(over: {
    enabled?: boolean;
    state?: "off" | "ok" | "degraded";
    asked?: boolean;
    real?: boolean;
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
        features: { container_capture: over.real ?? false },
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
