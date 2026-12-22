//! The library behind the `apppass` program.
//!
//! Everything the program does lives here: `app` is the vault and what can be done with it,
//! `cli` the command line and `ui` the interactive terminal interface. `src/main.rs` only
//! calls [`run`].
//!
//! [`run`] is the only thing exported. The modules work on the credential store of whoever
//! runs them, so they are not offered as an API for other programs to call.

// A password manager has no business doing pointer arithmetic. Unsafe code is refused by the
// compiler everywhere except in the two reviewed functions that carry their own exemption
// (`app::clipboard::keep_standard_streams_out_of_children` and
// `app::run::leave_interruptions_to_the_program`). A test counts the exemptions.
#![deny(unsafe_code)]

// `app` is shared by the command line and the TUI. A build with only one of them uses only
// part of it, which is not a defect worth a warning.
#[cfg_attr(not(all(feature = "console", feature = "tui")), allow(dead_code))]
mod app;

#[cfg(feature = "console")]
mod cli;

#[cfg(feature = "tui")]
mod ui;

/// Runs the application and returns the process exit code.
pub fn run() -> i32 {
    // The clipboard helper is this same program started with an internal flag. It is
    // recognised before anything else and never touches the vault.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(app::clipboard::HELPER_FLAG) {
        let clear_after =
            arguments.next().and_then(|seconds| seconds.parse().ok()).unwrap_or(app::clipboard::DEFAULT_CLEAR_AFTER);
        return app::clipboard::run_helper(clear_after);
    }

    // The process that keeps a vault unlocked is also this same program.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(app::session::HELPER_FLAG) {
        return app::session::run_helper(arguments.next().and_then(|seconds| seconds.parse().ok()).unwrap_or(0));
    }

    #[cfg(feature = "console")]
    {
        cli::run()
    }

    #[cfg(all(not(feature = "console"), feature = "tui"))]
    {
        if let Err(error) = app::vaults::select_asked(None) {
            eprintln!("Error: {error}");
            return error.exit_code();
        }
        match ui::run_tui() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("Error running UI: {}", e);
                1
            }
        }
    }

    #[cfg(all(not(feature = "console"), not(feature = "tui")))]
    {
        eprintln!("No features enabled. Please enable 'console' or 'tui' feature.");
        1
    }
}
