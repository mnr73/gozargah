import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

import ServiceDown from "./ServiceDown.vue";

const check = vi.hoisted(() => vi.fn());
vi.mock("@/modules/desktop", () => ({
    serviceCheck: check,
    startService: vi.fn(),
}));
vi.mock("@/stores/live", () => ({ useLiveStore: () => ({ stop: vi.fn(), start: vi.fn() }) }));

describe("ServiceDown", () => {
    beforeEach(() => check.mockReset());

    it("shows the terminal command when the service is installed, for desktops without a password window", async () => {
        check.mockResolvedValue({ state: "installed" });
        const w = mount(ServiceDown);
        await flushPromises();
        expect(w.text()).toContain("sudo systemctl enable --now gozargahd");
        expect(w.text()).toContain("Copy");
    });

    it("does not offer a command to start what is not installed", async () => {
        check.mockResolvedValue({ state: "not_installed" });
        const w = mount(ServiceDown);
        await flushPromises();
        expect(w.text()).not.toContain("sudo systemctl");
        expect(w.text()).toContain("not installed");
    });
});
