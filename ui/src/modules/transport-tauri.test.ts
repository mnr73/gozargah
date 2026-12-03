import { describe, expect, it } from "vitest";

import { ApiError } from "./transport";
import { interpret } from "./transport-tauri";

describe("tauri transport", () => {
    it("returns parsed JSON for a success and null for an empty body", () => {
        expect(interpret({ status: 200, body: '{"a":1}' })).toEqual({ a: 1 });
        expect(interpret({ status: 204, body: "" })).toBeNull();
    });
    it("turns the daemon's error shape into an ApiError", () => {
        try {
            interpret({ status: 422, body: '{"error":{"code":"invalid","message":"bad port"}}' });
            expect.unreachable();
        } catch (e) {
            expect(e).toBeInstanceOf(ApiError);
            expect((e as ApiError).status).toBe(422);
            expect((e as ApiError).code).toBe("invalid");
            expect((e as ApiError).message).toBe("bad port");
        }
    });
    it("still fails on an error whose body is not JSON", () => {
        expect(() => interpret({ status: 502, body: "Bad Gateway" })).toThrow(ApiError);
        expect(() => interpret({ status: 500, body: "" })).toThrow(ApiError);
    });
});
