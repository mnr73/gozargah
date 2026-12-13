import { reactive } from "vue";

import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import DnsPage from "./DnsPage.vue";

const api = vi.hoisted(() => vi.fn());
vi.mock("@/modules/transport", () => ({ api, ApiError: class ApiError extends Error {} }));
const live = reactive({
    status: null as unknown,
    dns: [] as unknown[],
    loadDns: vi.fn(),
    loadStatus: vi.fn(),
});
vi.mock("@/stores/live", () => ({ useLiveStore: () => live }));

const base = {
    provider: "cloudflare",
    route: { type: "auto" },
    fallback_plain: false,
    fallback_system: false,
    upstreams: [] as string[],
    enabled: true,
    scope: "all",
};
function serve(over: Record<string, unknown> = {}) {
    api.mockImplementation(async (method: string, path: string) => {
        if (method === "GET" && path === "/dns/settings") return { settings: { ...base, ...over } };
        return {};
    });
}
const mountPage = async () => {
    live.status = {
        security: { state: "ok" },
        proxies: [],
        dns: {
            enabled: true,
            active: true,
            encrypt: true,
            stats: { total: 0, encrypted_pct: 100, failures: 0 },
        },
    };
    const w = mount(DnsPage, { global: { stubs: { DnsModePicker: true, Teleport: true } } });
    await flushPromises();
    return w;
};
const sw = (w: ReturnType<typeof mount>, label: string) =>
    w.findAll("[role=switch]").find((b) => b.attributes("aria-label") === label)!;

describe("DnsPage: the fallback chain", () => {
    beforeEach(() => {
        api.mockReset();
        live.loadDns.mockReset();
        live.loadStatus.mockReset();
    });

    it("starts with both plain-text steps off and says the lookup would simply fail", async () => {
        serve();
        const w = await mountPage();
        expect(sw(w, "Fall back to your servers in plain text").attributes("aria-checked")).toBe(
            "false",
        );
        expect(sw(w, "Fall back to the system DNS in plain text").attributes("aria-checked")).toBe(
            "false",
        );
        expect(w.text()).toContain("Nothing is ever sent in plain text");
    });

    it("turning the last-resort step on changes the sentence, and saves exactly that choice", async () => {
        serve();
        const w = await mountPage();
        await sw(w, "Fall back to the system DNS in plain text").trigger("click");
        expect(w.text()).toContain("Gozargah tries the system's own dns");
        expect(w.text()).not.toContain("Nothing is ever sent in plain text");
        await w
            .findAll("button")
            .find((b) => b.text().includes("Save and apply"))!
            .trigger("click");
        await flushPromises();
        const patch = api.mock.calls.find((c) => c[0] === "PATCH" && c[1] === "/settings")!;
        expect(patch[2]).toMatchObject({ dns_fallback_system: true, dns_fallback_plain: false });
    });

    it("shows what is saved, and names the program's own resolver when no server is listed", async () => {
        serve({ fallback_plain: true, fallback_system: true });
        const w = await mountPage();
        expect(sw(w, "Fall back to your servers in plain text").attributes("aria-checked")).toBe(
            "true",
        );
        expect(sw(w, "Fall back to the system DNS in plain text").attributes("aria-checked")).toBe(
            "true",
        );
        expect(w.text()).toContain("The resolver each program asked");
    });

    it("names your own servers once some are listed", async () => {
        serve({ fallback_plain: true, upstreams: ["8.8.8.8"] });
        const w = await mountPage();
        expect(w.text()).toContain("Your servers");
        expect(w.text()).not.toContain("The resolver each program asked, in plain text");
    });
});
