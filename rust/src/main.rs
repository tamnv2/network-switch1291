#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod model;
#[cfg(windows)] mod net;
#[cfg(windows)] mod shell;
#[cfg(windows)] mod gui;
#[cfg(windows)] fn main() { gui::run(); }
#[cfg(not(windows))] fn main() { eprintln!("Network Switch 1291 targets Windows x64."); }
