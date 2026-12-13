/** What the two capture switches on the dashboard say. Pure, so the wording is testable. */
import type { ContainerMode, Status } from "@/modules/types";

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

/** The mode choices, with the plain sentence for each. Shown next to the Containers switch. */
export const CONTAINER_MODES: { value: ContainerMode; label: string; help: string }[] = [
    {
        value: "tproxy",
        label: "TCP and UDP (default)",
        help: "Everything a container sends to the internet follows your rules. It does not work when the system passes container traffic through iptables (net.bridge.bridge-nf-call-iptables = 1, which Docker usually causes).",
    },
    {
        value: "redirect",
        label: "TCP only (works with Docker's bridge filtering)",
        help: "Only TCP is captured: web, apt, composer, npm, docker pull, APIs. UDP of containers is NOT captured and goes out the normal way: DNS sent straight to an outside resolver, NTP and QUIC. Rules cannot affect them.",
    },
];

/**
 * Containers: needs capture. "On" is only green when the capture rule for containers is really in the firewall
 * (`features.container_capture`), not just because the setting says so. When it was asked for but the machine cannot
 * do it in the chosen mode, the daemon's own explanation is shown and the card is NOT green.
 */
export function containersView(s: Status): SwitchView {
    const asked = s.capture_containers;
    if (asked && s.container_problem) {
        return { on: true, tone: "bad", line: "Not capturing. Open Settings to fix this." };
    }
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
            line: s.features.container_redirect
                ? "On, TCP only. UDP of containers goes out the normal way."
                : "On. Container traffic follows your rules.",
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
