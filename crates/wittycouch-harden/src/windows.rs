// SPDX-License-Identifier: GPL-3.0-only
//! Two calls into Windows itself, which Rust has no safe way to make.
#![allow(unsafe_code)]

/// The system shows no box for a critical error, a crash (the program just ends) or a file it
/// cannot open.
pub(crate) const ERROR_MODE: u32 =
    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
const SEM_FAILCRITICALERRORS: u32 = 0x0001;
const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
/// Libraries are looked for in the system's own folder and nowhere else a person or program could
/// have put one: not the folder it was started from, and not the current folder.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[allow(non_snake_case)]
#[link(name = "kernel32")]
unsafe extern "system" {
    pub(crate) safe fn GetErrorMode() -> u32;
    safe fn SetErrorMode(mode: u32) -> u32;
    safe fn SetDefaultDllDirectories(flags: u32) -> i32;
}

pub fn apply() {
    SetErrorMode(GetErrorMode() | ERROR_MODE);
    set_default_dll_directories();
}

/// Whether the system took it.
pub(crate) fn set_default_dll_directories() -> bool {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CHO-017: run natively on Windows. The error boxes are off, and the system took the library
    /// folders.
    #[test]
    fn a_crash_shows_no_box_and_libraries_come_from_the_system_only() {
        super::super::apply();
        assert_eq!(GetErrorMode() & ERROR_MODE, ERROR_MODE);
        assert!(
            set_default_dll_directories(),
            "the system refused the library folders"
        );
    }
}
