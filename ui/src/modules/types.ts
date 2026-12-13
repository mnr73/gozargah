/** Shapes the UI uses, taken from the generated OpenAPI schema (api/schema.d.ts is the source of truth). */
import type { components } from "../../../api/schema";

type S = components["schemas"];

export type Action = S["Action"];
export type Matcher = S["Matcher"];
export type Rule = S["Rule"];
export type RuleInput = S["RuleInput"];
export type RuleList = S["RuleList"];
export type Proxy = S["Proxy"];
export type ProxyInput = S["ProxyInput"];
export type ProxyHealth = S["ProxyHealth"];
export type ProxyStatus = S["ProxyStatus"];
export type Connection = S["Connection"];
export type ConnectionPage = S["ConnectionPage"];
export type ConnectionDetail = S["ConnectionDetail"];
export type DnsLogEntry = S["DnsLogEntry"];
export type ProfileList = S["ProfileList"];
export type SettingsPatch = S["SettingsPatch"];
export type AuthInfo = S["AuthInfo"];
export type Settings = S["Settings"];
export type Network = S["Network"];
export type NetInterface = S["NetInterface"];
export type NetRoute = S["NetRoute"];

/** The status object is deliberately loose in the schema (nested objects), so the parts the UI reads are typed here. */
export type Verified =
    | { state: "off" }
    | { state: "ok"; at_ms: number }
    | { state: "degraded"; reason: string; at_ms: number };

export type ContainerMode = "tproxy" | "redirect";

export interface Features {
    dns_redirect: boolean;
    dns_leak_guard: boolean;
    dot_block: boolean;
    doh_block: boolean;
    kill_switch: boolean;
    ipv6_block: boolean;
    container_capture: boolean;
    /** The container rule in the firewall is the REDIRECT one (TCP only), not TPROXY. */
    container_redirect: boolean;
    dns_leak_packets: number;
    ipv6_block_packets: number;
    ks_packets: number;
}

export interface LeakTest {
    kind: string;
    outcome: "pass" | "fail" | "unknown";
    detail: string;
    at_ms: number;
}

export interface DnsStats {
    total: number;
    doh: number;
    cache: number;
    plain_fallbacks: number;
    failures: number;
    /** Answered by the system resolver on purpose (bypass list, or scope "proxied"). */
    direct?: number;
    encrypted_pct: number;
    last_error?: string | null;
    upstream?: string | null;
}

export interface Status {
    enabled: boolean;
    active_profile: string;
    profile_name: string;
    listen_port: number;
    security: Verified;
    features: Features;
    dns: {
        /** The setting: encrypt DNS while capture is on. */
        enabled: boolean;
        /** What is really happening: the redirect rule was read back from the firewall. */
        active: boolean;
        scope: "all" | "proxied";
        provider: string;
        route: { type: string; proxy_id?: string };
        fallback_plain: boolean;
        /** Last resort after your servers: the system resolver, in plain text. */
        fallback_system: boolean;
        /** The setting: DoH on. Off = plain text from `upstreams` (or the resolver the program asked). */
        encrypt: boolean;
        upstreams: string[];
        /** How many records and server rules are switched on. */
        records: number;
        server_rules: number;
        stats: DnsStats;
    };
    kill_switch: "on" | "off";
    /** The setting; `features.container_capture` says whether the firewall really holds it. */
    capture_containers: boolean;
    /** How containers are brought to the relay. */
    container_mode: ContainerMode;
    /** Set when container capture was asked for but cannot work as chosen here: why, and what to do. */
    container_problem: string | null;
    leak_tests: LeakTest[];
    ipv6: "block" | "pass";
    proxies: ProxyStatus[];
    connections: number;
    version: string;
}
