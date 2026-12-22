// SPDX-License-Identifier: GPL-3.0-only
//! What the program gives up before it connects to anything. What comes from a host PC is
//! parsed by the program, and that PC may be a stranger's, so the program cannot gain
//! privileges, write a core file or a file of any size, and dies with whoever started it
//! (Linux), and shows no crash dialog and loads no library from the folder it was started in
//! (Windows). Elsewhere nothing is done.
//!
//! The whole of the library forbids `unsafe`, so the two Windows calls live here, in a crate of
//! their own with the one module that allows it.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// Gives up what this system lets the program give up. Nothing here can fail in a way worth
/// stopping for: a system that refuses a step leaves the others in place.
pub fn apply() {
    #[cfg(target_os = "linux")]
    linux::apply();
    #[cfg(windows)]
    windows::apply();
}
