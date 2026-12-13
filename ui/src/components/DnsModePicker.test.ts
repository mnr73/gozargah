import { reactive } from "vue";

import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import DnsModePicker from "./DnsModePicker.vue";

const api = vi.hoisted(() => vi.fn());
vi.mock("@/modules/transport", () => ({ api, ApiError: class ApiError extends Error {} }));
const live = reactive({ status: null as unknown, loadStatus: vi.fn() });
vi.mock("@/stores/live", () => ({ useLiveStore: () => live }));

const set = (dns: Record<string, unknown>, security = "ok") => {
    live.status = {
        security: { state: security },
        dns: { enabled: true, active: true, encrypt: true, ...dns },
    };
};
const radio = (w: ReturnType<typeof mount>, text: string) =>
    w.findAll("[role=radio]").find((r) => r.text().includes(text))!;

describe("DnsModePicker", () => {
    beforeEach(() => {
        api.mockReset();
        api.mockResolvedValue({});
        live.loadStatus.mockReset();
    });

    it("shows the current mode as the checked one, for each of the three combinations", async () => {
        const cases: [Record<string, unknown>, string][] = [
            [{ enabled: true, encrypt: true }, "Gozargah answers, encrypted"],
            [{ enabled: true, encrypt: false }, "Gozargah answers, plain text"],
            [{ enabled: false, active: false, encrypt: true }, "Off"],
        ];
        for (const [dns, title] of cases) {
            set(dns);
            const w = mount(DnsModePicker);
            const checked = w
                .findAll("[role=radio]")
                .filter((r) => r.attributes("aria-checked") === "true");
            expect(checked).toHaveLength(1);
            expect(checked[0].text()).toContain(title);
        }
    });

    it("switches to encrypted or off at once, with the right settings", async () => {
        set({ enabled: true, encrypt: false });
        const w = mount(DnsModePicker);
        await radio(w, "Gozargah answers, encrypted").trigger("click");
        await flushPromises();
        expect(api).toHaveBeenLastCalledWith("PATCH", "/settings", {
            dns_enabled: true,
            dns_encrypt: true,
        });
        await radio(w, "Off").trigger("click");
        await flushPromises();
        expect(api).toHaveBeenLastCalledWith("PATCH", "/settings", { dns_enabled: false });
    });

    it("asks before sending lookups in plain text, and changes nothing until the user agrees", async () => {
        set({ enabled: true, encrypt: true });
        const w = mount(DnsModePicker);
        await radio(w, "Gozargah answers, plain text").trigger("click");
        expect(api).not.toHaveBeenCalled();
        const warn = w.find("[role=alert]");
        expect(warn.text()).toContain("see which sites you visit");
        await w
            .findAll("button")
            .find((b) => b.text() === "Keep it as it is")!
            .trigger("click");
        expect(api).not.toHaveBeenCalled();
        expect(w.find("[role=alert]").exists()).toBe(false);
        await radio(w, "Gozargah answers, plain text").trigger("click");
        await w
            .findAll("button")
            .find((b) => b.text() === "Use plain text")!
            .trigger("click");
        await flushPromises();
        expect(api).toHaveBeenCalledTimes(1);
        expect(api).toHaveBeenCalledWith("PATCH", "/settings", {
            dns_enabled: true,
            dns_encrypt: false,
        });
    });

    it("clicking the mode that is already chosen does nothing", async () => {
        set({ enabled: true, encrypt: true });
        const w = mount(DnsModePicker);
        await radio(w, "Gozargah answers, encrypted").trigger("click");
        expect(api).not.toHaveBeenCalled();
    });

    it("says what is really happening under the choice, not just the setting", async () => {
        set({ enabled: true, active: false }, "off");
        const w = mount(DnsModePicker);
        expect(w.find("[role=status]").text()).toContain("starts with capture");
    });
});
