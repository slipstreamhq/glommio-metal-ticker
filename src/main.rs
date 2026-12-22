//! Thin bare-metal UEFI entry point for `glommio-metal-ticker`.
//!
//! All hardware bootstrap, W^X SMP, PCIe probing, multi-queue RSS networking,
//! TLS 1.3, HTTP/3, crash-dump recovery, watchdog, and power-off live in
//! [`glommio_metal_node`]; all stock-ticker logic lives in pure-safe
//! (`#![forbid(unsafe_code)]`) modules [`app`], [`routes`], and [`ticker`].

#![no_std]
#![no_main]

extern crate alloc;

mod app;
mod routes;
mod ticker;

glommio_metal_node::metal_direct_main!(app::TickerNode, "metal-ticker");
