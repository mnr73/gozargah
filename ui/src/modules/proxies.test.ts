import { describe, expect, it } from "vitest";

import { emptyDraft, healthText, healthTone, toDraft, toInput, validate } from "./proxies";
import type { Proxy, ProxyHealth } from "./types";

const proxy = {
    id: "lab",
    name: "Lab",
    kind: "socks5",
    host: "10.0.0.2",
    port: 10808,
    has_password: true,
    username: "u",
    udp: "on",
} as Proxy;

describe("proxies", () => {
    it("validates the fields that can be wrong", () => {
        const d = emptyDraft();
        expect(validate(d)).toEqual({ name: expect.any(String) });
        d.name = "x";
        expect(validate(d)).toEqual({});
        expect(validate({ ...d, host: "http://a" }).host).toBeDefined();
        expect(validate({ ...d, host: "" }).host).toBeDefined();
        expect(validate({ ...d, port: "0" }).port).toBeDefined();
        expect(validate({ ...d, port: "65536" }).port).toBeDefined();
        expect(validate({ ...d, port: "80a" }).port).toBeDefined();
    });
    it("never reads a password back and only sends one the user typed", () => {
        const d = toDraft(proxy);
        expect(d.password).toBe("");
        expect(toInput(d, true)).not.toHaveProperty("password");
        expect(toInput({ ...d, password: "s3" }, true).password).toBe("s3");
        expect(toInput({ ...d, username: " " }, true).username).toBeNull();
        expect(toInput(d, true).port).toBe(10808);
    });
    it("describes health honestly", () => {
        expect(healthTone(undefined)).toBe("off");
        const up = { state: "up", latency_ms: 12 } as ProxyHealth;
        const down = { state: "down" } as ProxyHealth;
        expect(healthTone(up)).toBe("ok");
        expect(healthText(up)).toBe("Connected · 12 ms");
        expect(healthTone(down)).toBe("bad");
        expect(healthText(down)).toContain("blocked");
    });
});
