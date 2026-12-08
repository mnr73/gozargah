/** What the two capture switches on the dashboard say. Pure, so the wording is testable. */
import type { Status } from "@/modules/types";

export type Tone = "ok" | "warn" | "bad" | "off";

export interface SwitchView {
    /** The switch position: what was asked for. */
    on: boolean;
    tone: Tone;
    /** One short line under the title. */
    line: string;
}

/** Capture: on only counts as healthy when the daemon read the firewall back (`security.state === "ok"`). */
export function captureView(s: Status): SwitchView {
    const v = s.security;
    if (!s.enabled) {
        return {
            on: false,
            tone: "off",
            line: "Off. Traffic goes out the normal way.",
        };
    }
    if (v.state === "degraded") {
        return { on: true, tone: "bad", line: v.reason };
    }
    if (v.state === "ok") {
        return {
            on: true,
            tone: "ok",
            line: "On. Rules are checked in the firewall.",
        };
    }
    return { on: true, tone: "warn", line: "Starting. Not verified yet." };
}

/**
 * Containers: needs capture. "On" is only green when the capture rule for containers is really in the firewall
 * (`features.container_capture`), not just because the setting says so.
 */
export function containersView(s: Status): SwitchView {
    const asked = s.capture_containers;
    if (!s.enabled) {
        return {
            on: asked,
            tone: "off",
            line: asked ? "Will start with capture." : "Off. Containers go out the normal way.",
        };
    }
    const real = s.features.container_capture;
    if (asked && real) {
        return {
            on: true,
            tone: "ok",
            line: "On. Container traffic follows your rules.",
        };
    }
    if (asked && !real) {
        return {
            on: true,
            tone: s.security.state === "degraded" ? "bad" : "warn",
            line: "Asked for, but not in the firewall yet.",
        };
    }
    return {
        on: false,
        tone: "off",
        line: "Off. Containers go out the normal way.",
    };
}
