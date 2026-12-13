import { reactive } from "vue";

import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import DnsServersPage from "./DnsServersPage.vue";

const api = vi.hoisted(() => vi.fn());
vi.mock("@/modules/transport", () => ({
    api,
    ApiError: class ApiError extends Error {},
}));
const live = reactive({
    status: null as unknown,
    dns: [] as unknown[],
    loadDns: vi.fn(),
    loadStatus: vi.fn(),
});
vi.mock("@/stores/live", () => ({ useLiveStore: () => live }));

const status = (dns: Record<string, unknown>, security = "ok") => ({
    security: { state: security },
    dns: {
        enabled: true,
        active: true,
        encrypt: true,
        upstreams: [],
        records: 0,
        server_rules: 0,
        ...dns,
    },
});
const settings = {
    settings: {
        encrypt: true,
        upstreams: [],
        records: [{ name: "api.kavenegar.com", ips: ["46.102.138.125"], enabled: true }],
        server_rules: [],
    },
};

async function render() {
    const w = mount(DnsServersPage, {
        global: { stubs: { Teleport: true } },
    });
    await flushPromises();
    return w;
}

describe("DnsServersPage: records that do not apply must not look like they do", () => {
    beforeEach(() => {
        api.mockReset();
        api.mockResolvedValue(settings);
    });

    it("warns, names the cause and offers the fix when DNS is set to Off", async () => {
        live.status = status({ enabled: false, active: false });
        const w = await render();
        const alert = w.find("[role=alert]");
        expect(alert.exists()).toBe(true);
        expect(alert.text()).toContain("set to Off");
        expect(alert.text()).toContain("none of the records");
        const fix = w.findAll("button").find((b) => b.text().includes("Let Gozargah answer DNS"));
        expect(fix, "the fix button").toBeTruthy();
        // the saved record is still shown, not hidden
        expect(w.text()).toContain("api.kavenegar.com");
        api.mockClear();
        await fix!.trigger("click");
        await flushPromises();
        expect(api).toHaveBeenCalledWith("PATCH", "/settings", {
            dns_enabled: true,
            dns_encrypt: true,
        });
    });

    it("says it waits for capture when Gozargah is set to answer but capture is off", async () => {
        live.status = status({ enabled: true, active: false }, "off");
        const w = await render();
        expect(w.find("[role=alert]").text()).toContain("Waiting for capture");
        expect(w.text()).not.toContain("Let Gozargah answer DNS");
    });

    it("shows no warning while the firewall confirms the redirect", async () => {
        live.status = status({});
        const w = await render();
        expect(w.find("[role=alert]").exists()).toBe(false);
        expect(w.text()).toContain("Answering, encrypted (DoH)");
    });
});
