#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(windows)]
mod gui;
mod model;
#[cfg(windows)]
mod net;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod policy;
#[cfg(windows)]
mod shell;
#[cfg(windows)]
fn main() {
    gui::run();
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Network Switch 1291 targets Windows x64.");
}
