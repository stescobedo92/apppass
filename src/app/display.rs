//! Text that is safe to print on a terminal.
//!
//! A terminal obeys what it is sent: an escape sequence inside an application name can clear
//! the line, move the cursor, change the window title or write to the clipboard, and a
//! right-to-left override can make a name read as a different one. Names are validated when
//! they are created, but a vault made by 1.x, a file path or a mistyped argument can carry
//! anything. Everything supplied by the user goes through [`printable`] before it is printed.

use std::borrow::Cow;

/// Characters that change the order in which the surrounding text is displayed.
fn reorders_text(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether `c` could make a terminal do something, or show the text around it differently
/// from how it is stored.
pub fn is_unsafe_to_print(c: char) -> bool {
    c.is_control() || reorders_text(c)
}

/// `text` with every character that is unsafe to print replaced by its visible escape, such
/// as `\u{1b}`.
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_unsafe_to_print) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if is_unsafe_to_print(c) {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    Cow::Owned(shown)
}

/// A secret as it should be written to standard output: exact when a program is reading it,
/// and made safe when a terminal is displaying it.
pub fn secret_for_output(secret: &str, to_terminal: bool) -> Cow<'_, str> {
    if to_terminal {
        printable(secret)
    } else {
        Cow::Borrowed(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_text_is_printed_as_it_is() {
        for text in ["gmail", "My Bank (work)", "ñandú ✓ 日本", "aws,prod", ""] {
            assert_eq!(printable(text), text);
        }
    }

    #[test]
    fn escape_sequences_lose_their_effect() {
        let shown = printable("safe\x1b[2K\x1b[1Gspoofed-line\x1b]0;pwned-title\x07");

        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert_eq!(shown, "safe\\u{1b}[2K\\u{1b}[1Gspoofed-line\\u{1b}]0;pwned-title\\u{7}");
    }

    #[test]
    fn every_control_character_is_made_visible() {
        // C0 controls, DEL, and the C1 range (0x9b is a one-character CSI on some terminals).
        for control in ['\n', '\r', '\t', '\x08', '\x00', '\x7f', '\u{9b}', '\u{85}'] {
            let text = format!("a{control}b");
            let shown = printable(&text);
            assert!(!shown.chars().any(char::is_control), "{control:?} -> {shown:?}");
            assert!(shown.starts_with('a') && shown.ends_with('b') && shown.len() > 2, "{shown:?}");
        }
    }

    #[test]
    fn characters_that_reorder_text_on_screen_are_made_visible() {
        // A right-to-left override makes "gmail\u{202e}moc.live" display as "gmailevil.com".
        for hidden in ['\u{202e}', '\u{202a}', '\u{2066}', '\u{2069}', '\u{200f}', '\u{061c}'] {
            let text = format!("gmail{hidden}moc.live");
            let shown = printable(&text);
            assert!(!shown.contains(hidden), "{hidden:?} was printed raw");
            assert!(shown.contains("\\u{"), "{shown:?}");
        }
    }

    #[test]
    fn a_password_is_exact_for_a_program_and_safe_for_a_terminal() {
        let password = "pa\x1b[2Kss";

        assert_eq!(secret_for_output(password, false), password, "a pipe gets the exact value");
        assert!(!secret_for_output(password, true).chars().any(char::is_control));
    }
}
