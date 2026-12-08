/**
 * Drag to reorder a list with the plain HTML5 drag events: the rows swap places LIVE while you drag, and the
 * change is saved once, when you let go.
 *
 * Why live swapping and not an insertion line: dropping "above row 3" is hard to predict when you drag down; with
 * live swapping what you see during the drag is exactly what is saved.
 *
 * Two details that make it work everywhere:
 * - Firefox and WebKit do not start a drag unless `dataTransfer` has some data, so `dragstart` sets one.
 * - `dragover` fires many times a second on whatever is under the pointer. Swapping on every event moves the rows
 *   under the pointer and triggers the next swap at once (rows jump back and forth), so a swap is allowed at most
 *   once per `throttleMs`.
 */
import { type Ref, ref } from "vue";

export interface DragEventLike {
    preventDefault(): void;
    dataTransfer: {
        effectAllowed: string;
        dropEffect: string;
        setData(format: string, data: string): void;
    } | null;
}

export interface DragReorderOptions {
    /** Minimum time between two swaps. */
    throttleMs?: number;
    /** Injected so the tests do not depend on a real clock. */
    now?: () => number;
}

/** Pure: a copy of `list` with the item at `from` moved to `to`. */
export function moveItem<T>(list: readonly T[], from: number, to: number): T[] {
    const out = [...list];
    if (from < 0 || from >= out.length || to < 0 || to >= out.length || from === to) return out;
    const [item] = out.splice(from, 1);
    out.splice(to, 0, item);
    return out;
}

/**
 * @param source  the list as the page shows it when nothing is being dragged
 * @param onEnd   called ONCE when a drag finishes with a changed order and a real drop; the list keeps showing the
 *                new order until the returned promise settles (so it does not flash back to the old order)
 */
export function useDragReorder<T>(
    source: Ref<readonly T[]>,
    onEnd: (moved: T, toIndex: number) => void | Promise<void>,
    options: DragReorderOptions = {},
) {
    const throttleMs = options.throttleMs ?? 120;
    const now = options.now ?? (() => performance.now());

    /** The working copy while a drag (or its save) is in progress. */
    const working = ref<T[] | null>(null) as Ref<T[] | null>;
    const dragging = ref<T | null>(null) as Ref<T | null>;
    let startIndex = -1;
    let lastSwapAt = Number.NEGATIVE_INFINITY;
    // set by `drop`: the only dependable sign that the drag ended ON the list. `dropEffect` read in `dragend`
    // differs between engines (WebKit reports "none" for a good drop), so it is not used.
    let dropped = false;

    /** What the page should render. */
    const list = (): readonly T[] => working.value ?? source.value;

    function onDragStart(index: number, e: DragEventLike) {
        if (working.value) return; // a save from the previous drag is still running
        working.value = [...source.value];
        dragging.value = working.value[index] ?? null;
        startIndex = index;
        dropped = false;
        lastSwapAt = Number.NEGATIVE_INFINITY;
        if (e.dataTransfer) {
            e.dataTransfer.effectAllowed = "move";
            e.dataTransfer.setData("text/plain", String(index));
        }
    }

    function onDragOver(index: number, e: DragEventLike) {
        // always allow dropping here, or the browser shows a "not allowed" cursor and never fires `drop`
        e.preventDefault();
        if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
        const w = working.value;
        const item = dragging.value;
        if (!w || item === null) return;
        const from = w.indexOf(item);
        if (from === -1 || from === index) return;
        const t = now();
        if (t - lastSwapAt < throttleMs) return;
        lastSwapAt = t;
        working.value = moveItem(w, from, index);
    }

    function onDrop(e: Pick<DragEventLike, "preventDefault">) {
        e.preventDefault();
        dropped = true;
    }

    async function onDragEnd() {
        const w = working.value;
        const item = dragging.value;
        dragging.value = null;
        if (!w || item === null) return;
        const to = w.indexOf(item);
        // no `drop` = cancelled (Escape) or released outside the list
        if (!dropped || to === startIndex) {
            working.value = null;
            return;
        }
        try {
            await onEnd(item, to);
        } finally {
            working.value = null;
        }
    }

    return { list, dragging, onDragStart, onDragOver, onDrop, onDragEnd };
}
