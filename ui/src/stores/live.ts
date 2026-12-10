/**
 * Live state of the daemon. One WebSocket feeds the status, the connection table and the DNS log; REST fills the
 * gaps (first load, after a reconnect, when the server says we lagged).
 *
 * A protection is never shown as active from here unless `status.security.state === "ok"`: that value is what the
 * daemon read back from the firewall, not what was asked for.
 */
import { computed, ref, shallowRef } from "vue";

import { defineStore } from "pinia";

import { type Lookup, proxyName } from "@/modules/names";
import { applyOpenBytes, mergeConnections, windowed } from "@/modules/summary";
import { ApiError, api, openEvents } from "@/modules/transport";
import type {
    Connection,
    ConnectionPage,
    DnsLogEntry,
    ProfileList,
    RuleList,
    Status,
} from "@/modules/types";
import { useSessionStore } from "@/stores/session";

const MAX_CONNS = 1000;
const MAX_DNS = 500;
const MAX_EVENTS = 50;

export interface UiEvent {
    at: number;
    kind: "info" | "warn" | "bad" | "ok";
    title: string;
    detail?: string;
}

export const useLiveStore = defineStore("live", () => {
    const status = shallowRef<Status | null>(null);
    const conns = shallowRef<Connection[]>([]);
    const dns = shallowRef<DnsLogEntry[]>([]);
    const events = ref<UiEvent[]>([]);
    const loaded = ref(false);
    const profiles = shallowRef<ProfileList["profiles"]>([]);
    const rules = shallowRef<RuleList["rules"]>([]);
    const paused = ref(false);
    const now = ref(Date.now());
    let socket: { close(): void } | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let tick: ReturnType<typeof setInterval> | null = null;
    let attempts = 0;
    let stopped = true;
    let dnsSeq = 0;
    const throughput = ref<{ at: number; up: number; down: number }[]>([]);
    let lastBytes = { up: 0, down: 0 };

    const verified = computed(() => status.value?.security.state === "ok");

    function note(e: Omit<UiEvent, "at">) {
        events.value = [{ at: Date.now(), ...e }, ...events.value].slice(0, MAX_EVENTS);
    }

    async function loadStatus() {
        status.value = await api<Status>("GET", "/status");
    }

    async function loadConns() {
        const [recent, open] = await Promise.all([
            api<ConnectionPage>("GET", `/connections?limit=${MAX_CONNS}`),
            api<ConnectionPage>("GET", `/connections?limit=${MAX_CONNS}&open=true`),
        ]);
        conns.value = mergeConnections(recent.items as Connection[], open.items as Connection[]);
    }

    /**
     * The stream only carries a connection's bytes when it closes, so a connection that is still open would look
     * silent. Asking for just the open ones is cheap (a few dozen rows) and keeps the byte counts honest.
     */
    async function refreshOpen() {
        if (paused.value) return;
        const open = await api<ConnectionPage>("GET", `/connections?limit=${MAX_CONNS}&open=true`);
        conns.value = applyOpenBytes(conns.value, open.items as Connection[]);
    }

    async function loadDns() {
        const list = await api<DnsLogEntry[]>("GET", `/dns/queries?limit=${MAX_DNS}`);
        dns.value = list;
        dnsSeq = list.reduce((m, e) => Math.max(m, e.seq ?? 0), dnsSeq);
    }

    /** Profiles and the active profile's rules: only used to turn ids into names. */
    async function loadNames() {
        const [p, r] = await Promise.all([
            api<ProfileList>("GET", "/profiles"),
            api<RuleList>("GET", "/rules"),
        ]);
        profiles.value = p.profiles;
        rules.value = [...r.rules].sort((a, b) => a.priority - b.priority);
    }

    /** Ids to names, for every screen that would otherwise print `pmx7xker3`. */
    const lookup = computed<Lookup>(() => ({
        proxies: status.value?.proxies ?? [],
        profiles: profiles.value,
        rules: rules.value,
    }));

    async function loadAll() {
        await Promise.all([loadStatus(), loadConns(), loadDns(), loadNames().catch(() => {})]);
        loaded.value = true;
    }

    function applyConnections(m: {
        opened?: Connection[];
        closed?: { id: number; bytes_up: number; bytes_down: number }[];
    }) {
        if (paused.value) return;
        let list = conns.value;
        if (m.opened?.length) {
            const have = new Set(list.map((c) => c.id));
            list = windowed(
                [...m.opened.filter((c) => !have.has(c.id)).reverse(), ...list],
                MAX_CONNS,
            );
        }
        if (m.closed?.length) {
            const done = new Map(m.closed.map((c) => [c.id, c]));
            list = list.map((c) => {
                const d = done.get(c.id);
                return d
                    ? {
                          ...c,
                          bytes_up: d.bytes_up,
                          bytes_down: d.bytes_down,
                          ended_ms: c.ended_ms ?? Date.now(),
                      }
                    : c;
            });
        }
        conns.value = list;
    }

    /** Finished rows are gone on the server (Clear); open connections stay. */
    function dropFinished() {
        conns.value = conns.value.filter((c) => c.ended_ms == null);
    }

    function onMessage(m: Record<string, unknown>) {
        switch (m.type) {
            case "hello":
                dnsSeq = Number(m.dns_seq ?? 0);
                break;
            case "status":
                status.value = m.data as Status;
                break;
            case "connections":
                applyConnections(m as never);
                break;
            case "dns": {
                const entries = (m.entries as DnsLogEntry[]) ?? [];
                if (entries.length && !paused.value) {
                    dns.value = [...entries.reverse(), ...dns.value].slice(0, MAX_DNS);
                    dnsSeq = Math.max(dnsSeq, ...entries.map((e) => e.seq ?? 0));
                }
                break;
            }
            case "events":
                for (const ev of (m.items as {
                    event: string;
                    proxy_id?: string;
                    state?: string;
                }[]) ?? [])
                    describe(ev);
                break;
            case "lagged":
                // the server dropped messages for us: refetch instead of showing a table with holes
                void loadAll().catch(() => {});
                break;
        }
    }

    function describe(ev: { event: string; proxy_id?: string; state?: string }) {
        switch (ev.event) {
            case "connections_cleared":
                dropFinished();
                break;
            case "config_changed":
                // a rule, proxy or profile was added, renamed or removed (here or from the CLI): names follow
                void loadNames().catch(() => {});
                break;
            case "proxy_state_changed":
                note({
                    kind: ev.state === "up" ? "ok" : ev.state === "down" ? "bad" : "warn",
                    title: `Proxy ${proxyName(lookup.value, ev.proxy_id ?? "")} is ${ev.state}`,
                });
                break;
            case "proxy_down":
                note({
                    kind: "bad",
                    title: `Connection blocked: ${proxyName(lookup.value, ev.proxy_id ?? "")} is down`,
                    detail: "Traffic is dropped, never sent direct",
                });
                break;
            case "security_changed":
                note({ kind: "info", title: "Protection state changed" });
                break;
            case "network_changed":
                note({
                    kind: "info",
                    title: "Network changed",
                    detail: "Rules re-applied and verified",
                });
                break;
            case "leak_tests":
                note({ kind: "info", title: "Leak tests finished" });
                break;
        }
    }

    function connect() {
        if (stopped) return;
        const session = useSessionStore();
        socket = openEvents(
            ["connections", "events", "status", "dns"],
            (m) => {
                if (attempts > 0 || session.connection !== "connected") {
                    attempts = 0;
                    session.connection = "connected";
                }
                onMessage(m);
            },
            (reason) => {
                socket = null;
                if (stopped) return;
                if (reason === "unauthorized") {
                    // refused before opening: either the session ended or the service is down; ask which
                    void session
                        .refresh()
                        .then(() => {
                            if (!session.info?.authenticated) session.expired();
                            else schedule();
                        })
                        .catch(() => {
                            session.connection = "offline";
                            schedule();
                        });
                    return;
                }
                session.connection = "reconnecting";
                schedule();
            },
        );
    }

    function schedule() {
        if (stopped || timer) return;
        attempts++;
        const wait = Math.min(15000, 500 * 2 ** Math.min(attempts, 5));
        timer = setTimeout(() => {
            timer = null;
            const session = useSessionStore();
            // after a gap, refetch everything before trusting the stream again
            void loadAll()
                .then(connect)
                .catch((e) => {
                    if (e instanceof ApiError && e.status === 401) session.expired();
                    else {
                        session.connection =
                            e instanceof ApiError && e.code === "offline"
                                ? "offline"
                                : "reconnecting";
                        schedule();
                    }
                });
        }, wait);
    }

    function sampleThroughput() {
        let up = 0;
        let down = 0;
        for (const c of conns.value) {
            up += c.bytes_up;
            down += c.bytes_down;
        }
        const dUp = Math.max(0, up - lastBytes.up);
        const dDown = Math.max(0, down - lastBytes.down);
        lastBytes = { up, down };
        throughput.value = [...throughput.value, { at: Date.now(), up: dUp, down: dDown }].slice(
            -60,
        );
    }

    async function start() {
        if (!stopped) return;
        stopped = false;
        attempts = 0;
        tick = setInterval(() => {
            now.value = Date.now();
            if (!paused.value) sampleThroughput();
        }, 1000);
        try {
            await loadAll();
            lastBytes = conns.value.reduce(
                (a, c) => ({ up: a.up + c.bytes_up, down: a.down + c.bytes_down }),
                { up: 0, down: 0 },
            );
            connect();
        } catch (e) {
            const session = useSessionStore();
            if (e instanceof ApiError && e.status === 401) session.expired();
            else {
                session.connection = "offline";
                schedule();
            }
        }
    }

    function stop() {
        stopped = true;
        socket?.close();
        socket = null;
        if (timer) clearTimeout(timer);
        if (tick) clearInterval(tick);
        timer = null;
        tick = null;
        loaded.value = false;
        status.value = null;
        conns.value = [];
        dns.value = [];
    }

    return {
        status,
        conns,
        dropFinished,
        dns,
        events,
        loaded,
        paused,
        now,
        throughput,
        verified,
        start,
        stop,
        loadStatus,
        loadConns,
        refreshOpen,
        loadDns,
        loadAll,
        loadNames,
        lookup,
        profiles,
        rules,
        note,
    };
});
