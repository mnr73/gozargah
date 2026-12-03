/** Pure helpers of the Settings page. */

export function portError(v: string): string {
    const n = Number(v);
    if (!/^\d{1,5}$/.test(v.trim()) || n < 1024 || n > 65535)
        return "Use a port from 1024 to 65535";
    return "";
}

/** One executable pattern per line; blank lines and duplicates are dropped. */
export function parseBypass(text: string): string[] {
    return [
        ...new Set(
            text
                .split("\n")
                .map((l) => l.trim())
                .filter(Boolean),
        ),
    ];
}

export function bypassError(list: string[]): string {
    const bad = list.find((p) => !p.startsWith("/") && !p.startsWith("*"));
    return bad ? `"${bad}" must be a full path (/usr/bin/x) or start with * (*/sing-box)` : "";
}

export function passwordError(next: string, again: string): string {
    if (next.length < 10) return "Use at least 10 characters";
    if (next !== again) return "The two passwords are different";
    return "";
}

/** Group a TOTP secret in blocks of four so it can be typed from the screen. */
export function groupSecret(s: string): string {
    return s
        .replace(/\s+/g, "")
        .replace(/(.{4})/g, "$1 ")
        .trim();
}

export function codeError(code: string): string {
    return /^\d{6}$/.test(code.trim()) ? "" : "The code has 6 digits";
}
