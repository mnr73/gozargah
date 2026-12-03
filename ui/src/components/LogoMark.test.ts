import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";

import design from "../../../design/icon/gozargah-app-icon.svg?raw";
import LogoMark from "./LogoMark.vue";

const paths = (text: string) => [...text.matchAll(/ d="([^"]+)"/g)].map((m) => m[1]);

describe("LogoMark", () => {
    it("draws exactly the paths of design/icon/gozargah-app-icon.svg", () => {
        const html = mount(LogoMark).html();
        expect(paths(html)).toEqual(paths(design));
        for (const colour of ["#0d1b24", "#3daee9", "#e6f3fa"]) expect(html).toContain(colour);
    });
    it("gives every instance its own clip path id", () => {
        const a = mount(LogoMark)
            .html()
            .match(/gzg-l-(\w+)/)?.[1];
        const b = mount(LogoMark)
            .html()
            .match(/gzg-l-(\w+)/)?.[1];
        expect(a && b && a !== b).toBe(true);
    });
});
