// SPDX-License-Identifier: GPL-3.0-only
//! Two calls into Windows itself (through `windows-sys`), which Rust has no safe way to make.
//! Libraries are then looked for in the system's own folder and nowhere else a person or program
//! could have put one: not the folder it was started from, and not the current folder.
#![allow(unsafe_code)]

use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    SetErrorMode,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};

/// The system shows no box for a critical error, a crash (the program just ends) or a file it
/// cannot open.
pub(crate) const ERROR_MODE: u32 =
    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;

pub(crate) fn error_mode() -> u32 {
    // SAFETY: takes no argument and only reads the process's error mode.
    unsafe { GetErrorMode() }
}

pub fn apply() {
    // SAFETY: takes flags by value and changes only this process's error mode.
    unsafe { SetErrorMode(error_mode() | ERROR_MODE) };
    set_default_dll_directories();
}

/// Whether the system took it.
pub(crate) fn set_default_dll_directories() -> bool {
    // SAFETY: takes flags by value; it changes where later library loads look.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CHO-017: run natively on Windows. The error boxes are off, and the system took the library
    /// folders.
    #[test]
    fn a_crash_shows_no_box_and_libraries_come_from_the_system_only() {
        super::super::apply();
        assert_eq!(error_mode() & ERROR_MODE, ERROR_MODE);
        assert!(
            set_default_dll_directories(),
            "the system refused the library folders"
        );
    }
}
