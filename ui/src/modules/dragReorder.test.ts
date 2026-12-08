import { ref } from "vue";

import { describe, expect, it, vi } from "vitest";

import { type DragEventLike, moveItem, useDragReorder } from "@/modules/dragReorder";

const ev = (dropEffect = "move"): DragEventLike & { data: string[]; prevented: number } => {
    const s = {
        data: [] as string[],
        prevented: 0,
        preventDefault() {
            s.prevented++;
        },
        dataTransfer: {
            effectAllowed: "",
            dropEffect,
            setData(_f: string, d: string) {
                s.data.push(d);
            },
        },
    };
    return s;
};

function setup(items = ["a", "b", "c", "d"], throttleMs = 100) {
    let t = 1000;
    const source = ref<string[]>(items);
    const onEnd = vi.fn();
    const d = useDragReorder(source, onEnd, { throttleMs, now: () => t });
    return { d, onEnd, source, advance: (ms: number) => (t += ms) };
}

describe("moveItem", () => {
    it("moves forward and backward without touching the input", () => {
        const a = ["a", "b", "c", "d"];
        expect(moveItem(a, 0, 2)).toEqual(["b", "c", "a", "d"]);
        expect(moveItem(a, 3, 0)).toEqual(["d", "a", "b", "c"]);
        expect(a).toEqual(["a", "b", "c", "d"]);
    });
    it("ignores positions outside the list and a move onto itself", () => {
        expect(moveItem(["a", "b"], 0, 5)).toEqual(["a", "b"]);
        expect(moveItem(["a", "b"], -1, 0)).toEqual(["a", "b"]);
        expect(moveItem(["a", "b"], 1, 1)).toEqual(["a", "b"]);
    });
});

describe("useDragReorder", () => {
    it("dragstart sets data (Firefox/WebKit need it to start a drag) and allows a move", () => {
        const { d } = setup();
        const e = ev();
        d.onDragStart(0, e);
        expect(e.data).toEqual(["0"]);
        expect(e.dataTransfer?.effectAllowed).toBe("move");
    });

    it("dragover always allows the drop, even when nothing changes", () => {
        const { d } = setup();
        const e = ev();
        d.onDragOver(1, e); // no drag in progress
        expect(e.prevented).toBe(1);
        expect(e.dataTransfer?.dropEffect).toBe("move");
    });

    it("rows swap live while dragging and the saved result is what was shown", async () => {
        const { d, onEnd, advance } = setup();
        d.onDragStart(0, ev());
        advance(200);
        d.onDragOver(2, ev());
        expect(d.list()).toEqual(["b", "c", "a", "d"]);
        d.onDrop(ev());
        await d.onDragEnd();
        expect(onEnd).toHaveBeenCalledTimes(1);
        expect(onEnd).toHaveBeenCalledWith("a", 2);
    });

    it("a second swap inside the throttle window is ignored (no jumping back and forth)", () => {
        const { d, advance } = setup();
        d.onDragStart(0, ev());
        advance(200);
        d.onDragOver(1, ev());
        expect(d.list()).toEqual(["b", "a", "c", "d"]);
        advance(30);
        d.onDragOver(2, ev());
        expect(d.list()).toEqual(["b", "a", "c", "d"]);
        advance(100);
        d.onDragOver(2, ev());
        expect(d.list()).toEqual(["b", "c", "a", "d"]);
    });

    it("hovering over the dragged row itself changes nothing", () => {
        const { d, advance } = setup();
        d.onDragStart(1, ev());
        advance(200);
        d.onDragOver(1, ev());
        expect(d.list()).toEqual(["a", "b", "c", "d"]);
    });

    it("nothing is saved when the order did not change", async () => {
        const { d, onEnd } = setup();
        d.onDragStart(1, ev());
        d.onDrop(ev());
        await d.onDragEnd();
        expect(onEnd).not.toHaveBeenCalled();
        expect(d.list()).toEqual(["a", "b", "c", "d"]);
    });

    it("a cancelled drag (dropEffect none) restores the old order and saves nothing", async () => {
        const { d, onEnd, advance } = setup();
        d.onDragStart(0, ev());
        advance(200);
        d.onDragOver(3, ev());
        expect(d.list()).toEqual(["b", "c", "d", "a"]);
        await d.onDragEnd(); // released outside the list: no drop event
        expect(onEnd).not.toHaveBeenCalled();
        expect(d.list()).toEqual(["a", "b", "c", "d"]);
    });

    it("a good drop is saved even if the engine reports dropEffect none at the end (WebKit)", async () => {
        const { d, onEnd, advance } = setup();
        d.onDragStart(0, ev("none"));
        advance(200);
        d.onDragOver(1, ev("none"));
        d.onDrop(ev("none"));
        await d.onDragEnd();
        expect(onEnd).toHaveBeenCalledWith("a", 1);
    });

    it("keeps showing the new order until the save finishes, then follows the source", async () => {
        const { d, source, advance } = setup();
        let finish!: () => void;
        const slow = new Promise<void>((r) => (finish = r));
        const onEnd = vi.fn(() => slow);
        const x = useDragReorder(source, onEnd, { throttleMs: 0, now: () => 0 });
        x.onDragStart(0, ev());
        advance(1);
        x.onDragOver(1, ev());
        x.onDrop(ev());
        const ending = x.onDragEnd();
        expect(x.list()).toEqual(["b", "a", "c", "d"]); // no flash back to a,b,c,d
        source.value = ["b", "a", "c", "d"]; // the page reloaded the saved order
        finish();
        await ending;
        expect(x.list()).toEqual(["b", "a", "c", "d"]);
        void d;
    });

    it("a failed save also hands the list back to the source", async () => {
        const { source } = setup();
        const x = useDragReorder(source, () => Promise.reject(new Error("no")), {
            throttleMs: 0,
            now: () => 0,
        });
        x.onDragStart(0, ev());
        x.onDragOver(2, ev());
        x.onDrop(ev());
        await expect(x.onDragEnd()).rejects.toThrow("no");
        expect(x.list()).toEqual(["a", "b", "c", "d"]);
    });

    it("a new drag cannot start while the previous save is still running", async () => {
        const { source } = setup();
        let finish!: () => void;
        const x = useDragReorder(source, () => new Promise<void>((r) => (finish = r)), {
            throttleMs: 0,
            now: () => 0,
        });
        x.onDragStart(0, ev());
        x.onDragOver(1, ev());
        x.onDrop(ev());
        const ending = x.onDragEnd();
        x.onDragStart(2, ev());
        expect(x.dragging.value).toBeNull();
        finish();
        await ending;
    });
});
