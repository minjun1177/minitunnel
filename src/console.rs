//! Windows console setup.
//!
//! The dashboard speaks ANSI and draws with box-drawing characters. A Windows
//! console does neither by default: escape sequences are printed literally
//! unless virtual-terminal processing is switched on, and non-ASCII output is
//! mangled unless the output code page is UTF-8. Both are one call each, so we
//! declare the two kernel32 entry points rather than take a dependency.

/// Prepares stdout for ANSI + UTF-8 output. A no-op everywhere but Windows,
/// and harmless when stdout is a pipe rather than a console.
pub fn prepare() {
    #[cfg(windows)]
    windows::prepare();
}

#[cfg(windows)]
mod windows {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    const CP_UTF8: u32 = 65001;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> isize;
        fn GetConsoleMode(handle: isize, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: isize, mode: u32) -> i32;
        fn SetConsoleOutputCP(code_page: u32) -> i32;
    }

    pub fn prepare() {
        unsafe {
            SetConsoleOutputCP(CP_UTF8);
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut mode = 0u32;
            // Fails when stdout is redirected, which is fine: there is no
            // console to configure in that case.
            if GetConsoleMode(handle, &mut mode) != 0 {
                SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

/// True when the terminal can be expected to render box-drawing characters.
/// Used to pick the dashboard's default glyph set.
pub fn unicode_ok() -> bool {
    #[cfg(windows)]
    {
        // After `prepare()` the code page is UTF-8, but an old conhost may
        // still render poorly; honour an explicit opt-out.
        std::env::var("MINITUNNEL_ASCII").is_err()
    }
    #[cfg(not(windows))]
    {
        std::env::var("MINITUNNEL_ASCII").is_err()
    }
}
