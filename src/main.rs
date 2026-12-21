// All of the program is in the library (`src/lib.rs`); this is only its entry point.
#![deny(unsafe_code)]

fn main() {
    std::process::exit(apppass::run());
}
