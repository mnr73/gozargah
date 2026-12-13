//! Gozargah core: pure model + rule engine first, system plumbing (guard, relay, procmon) on top.
//! Rule: modules marked "pure" never touch the OS and are covered by unit tests.

pub mod app;
pub mod auth;
pub mod conntable; // pure
pub mod control;
pub mod dnsmasq;
pub mod dnsserver;
pub mod dnswire; // pure
pub mod doh;
pub mod domains; // pure
pub mod engine; // pure
pub mod events; // pure
pub mod glob; // pure
pub mod guard;
pub mod health;
pub mod ids; // pure
pub mod leak;
pub mod model; // pure
pub mod net;
pub mod netwatch;
pub mod procmon;
pub mod profile_io; // pure
pub mod relay;
pub mod resolver;
pub mod rulelist; // pure
pub mod sniff; // pure
pub mod store;
pub mod upstream;
