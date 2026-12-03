//! Gozargah core: pure model + rule engine first, system plumbing (guard, relay, procmon) on top.
//! Rule: modules marked "pure" never touch the OS and are covered by unit tests.

pub mod app;
pub mod conntable; // pure
pub mod control;
pub mod domains; // pure
pub mod engine; // pure
pub mod events; // pure
pub mod glob; // pure
pub mod guard;
pub mod health;
pub mod ids; // pure
pub mod model; // pure
pub mod net;
pub mod procmon;
pub mod relay;
pub mod store;
pub mod upstream;
