# Project Vision: Linux Proxy Routing & Network Control Manager

I want to build a modern Linux application for managing, monitoring, securing, and routing network traffic.

The main idea is to combine the best concepts from applications like **Proxifier, ZeroOmega, Portmaster, and Windows Firewall Control** into one unified product.

This application is NOT intended to be another V2Ray client or proxy server manager.

Users may already have applications such as v2rayN, v2rayA, Xray, or sing-box running on their systems. Those applications are responsible for establishing proxy connections and providing local proxy endpoints.

Our application should consume these existing proxy endpoints and focus on controlling where system traffic goes.

For example, a user might configure a local SOCKS5 proxy at `127.0.0.1:10808`, and our application should decide which applications or connections use that proxy, which connect directly, and which are blocked.

## Core Capabilities

The application should provide:

- Management of multiple generic proxy endpoints, primarily SOCKS5 and HTTP/HTTPS proxies.
- Application-based traffic routing.
- Domain, IP, CIDR, port, and protocol-based routing rules.
- Direct, Proxy, and Block actions.
- Rule priorities, groups, profiles, and quick switching.
- Real-time network traffic monitoring.
- Application and process identification, including PID and executable path where available.
- Connection inspection, destination information, traffic statistics, and routing decision explanations.
- Creating routing rules directly from monitored connections.
- Firewall policies, including Allow All, Default Deny, Interactive, and Proxy Only.
- Interactive notifications for previously unmatched connections.
- Temporary and permanent application permissions.
- Learning Mode for discovering application network behavior.
- DNS management with encrypted DNS support, including DoH, DoT, and potentially DNSCrypt or DoQ.
- DNS query monitoring and DNS leak prevention.
- IP leak protection, IPv4/IPv6 handling, and Kill Switch.
- Proxy failure detection and prevention of unintended direct fallback.
- Network interface and routing information.
- Network profiles that combine proxy selection, routing rules, firewall policies, DNS settings, and security preferences.

The product should give users meaningful control over their network traffic without requiring them to understand complicated Linux networking internals.

## Product Philosophy

The application should be:

- Easy to use for beginners.
- Powerful enough for advanced users.
- Transparent about routing decisions.
- Secure by design.
- Reliable during network failures and system restarts.
- Efficient in CPU and memory usage.
- Modular and maintainable.

Use progressive disclosure: keep the common workflows simple while making advanced networking controls accessible when needed.

Never show a security feature as active unless its actual system-level state has been verified.

Never silently bypass a configured proxy or security policy.

## Reference Applications

Study these products and learn from their strengths:

- **Proxifier:** Application-based routing, connection monitoring, routing rules, and proxy assignment.
- **ZeroOmega:** Simple proxy configuration, profiles, quick switching, and beginner-friendly rule management.
- **Portmaster:** Network activity monitoring, application awareness, firewall policies, and network security UX.
- **Windows Firewall Control:** Interactive firewall decisions, default-deny policies, and application access management.
- **Simple DNSCrypt / dnscrypt-proxy:** Encrypted DNS concepts and provider management.

Use these as product and UX references, not as specifications to copy.

Also investigate relevant open-source Linux networking projects and mature tools that could help implement the required functionality.

## Technical Direction

The preferred technology stack is:

- Vue 3 + TypeScript for the shared frontend.
- Tailwind CSS for styling.
- Pinia for frontend state management.
- Rust for the application core and networking-related services.
- Tauri 2 for the optional desktop application shell.
- SQLite for local persistent configuration and data.

The product must use a **Dual Interface / Local-first Architecture**:

1. Desktop Mode: Tauri desktop application with the shared Vue frontend and local Rust core.
2. Headless Server Mode: The same Rust core and API, with the Vue frontend served through HTTP and accessible from a browser.

Both modes must use the same core business logic and API contracts.

The core must operate independently of the GUI lifecycle.

The GUI must never need to run as root. Privileged networking operations must be isolated behind a restricted and secure service boundary.

For Linux networking, investigate appropriate combinations of TUN, nftables, cgroups, eBPF, and other native mechanisms. Do not assume a particular technology is the best solution without evaluating its practical limitations.

The application should integrate with existing proxy endpoints rather than implementing its own VLESS, VMess, Trojan, Shadowsocks, or subscription management system.

## User Experience

The UI should be modern, polished, and consistent with contemporary Linux desktop applications.

Support both light and dark themes.

The main interface should include:

- Dashboard
- Traffic Monitor
- Routing Rules
- Proxy Management
- DNS
- Security
- Network Overview
- Network Profiles
- Settings

Provide a fast command palette, contextual actions, useful notifications, and keyboard-friendly workflows.

Users should be able to inspect a connection and create a rule for it without navigating through multiple unrelated screens.

The application should feel simple on the surface while offering powerful capabilities underneath.

## Architecture and Engineering Expectations

Act as a senior software architect and engineer.

First understand the product requirements and investigate technical feasibility.

Make reasonable technical decisions, but document important architectural choices and their trade-offs.

Prefer mature, actively maintained dependencies over unnecessary custom implementations.

Keep networking logic, proxy integration, DNS management, security enforcement, API, and UI responsibilities clearly separated.

Do not overengineer hypothetical future requirements.

Security-sensitive functionality must be validated through real Linux networking tests, not merely mocked tests or UI demonstrations.

Pay special attention to process identification, TCP/UDP handling, DNS leak prevention, IPv6, firewall coexistence, proxy failures, and safe rollback of networking changes.

The product should initially focus on managing a single local Linux machine, while keeping its architecture suitable for future headless server deployments.

Do not build multi-host orchestration as part of the initial scope.

## Your Responsibility

Take ownership of the technical analysis and project planning.

Review the requirements, identify ambiguities, investigate available technologies, and propose an architecture that can realistically deliver this product.

You are encouraged to challenge technical assumptions and recommend better approaches when justified.

Do not blindly follow the proposed stack if research demonstrates a better option.

Do not begin by building a large UI or generating large amounts of code.

First establish a clear technical direction, identify the most important risks, and propose a practical implementation plan.

The ultimate goal is to build a reliable, modern Linux network control application that combines the usability of ZeroOmega, the routing capabilities of Proxifier, and the monitoring and security capabilities of Portmaster and Windows Firewall Control.

**This is a network routing and security management product, not a proxy client.**