//! Real-time password strength indicator for custom passwords and master passwords.

use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

#[cfg(feature = "console")]
const MEASURED_CHARS: usize = 100;

/// Strength evaluation shown while typing a password. Never contains the password itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Estimate {
    pub score: u8,
    pub label: &'static str,
    pub summary: String,
}

/// Evaluates `password` considering `context` (application name, username, etc.) without ever
/// echoing `password` in the result. Returns `None` when `password` is empty.
pub fn evaluate(password: &str, context: &[&str]) -> Option<Estimate> {
    if password.is_empty() {
        return None;
    }
    if crate::app::passphrase::is_from_the_old_generator(password) {
        return Some(Estimate {
            score: 0,
            label: "Very weak",
            summary: "Old generator pattern (only 5,696 possibilities)".to_string(),
        });
    }
    #[cfg(feature = "console")]
    {
        evaluate_with_zxcvbn(password, context)
    }
    #[cfg(not(feature = "console"))]
    {
        let _ = context;
        Some(evaluate_by_entropy(password))
    }
}

#[cfg(feature = "console")]
fn evaluate_with_zxcvbn(password: &str, context: &[&str]) -> Option<Estimate> {
    let known: Vec<&str> = context
        .iter()
        .copied()
        .flat_map(|text| std::iter::once(text).chain(text.split(|c: char| !c.is_alphanumeric())))
        .filter(|word| word.chars().count() > 2)
        .collect();
    let measured = zeroize::Zeroizing::new(password.chars().take(MEASURED_CHARS).collect::<String>());
    let estimate = zxcvbn::zxcvbn(&measured, &known);
    let score = u8::from(estimate.score()).min(4);
    let crack = estimate.crack_times().offline_slow_hashing_1e4_per_second().to_string();
    let warning = estimate
        .feedback()
        .and_then(|feedback| feedback.warning())
        .map(|w| format!(" — {}", w.to_string().trim_end_matches('.')))
        .unwrap_or_default();
    Some(Estimate { score, label: label_for(score), summary: format!("Crack time: {crack}{warning}") })
}

#[cfg(not(feature = "console"))]
fn evaluate_by_entropy(password: &str) -> Estimate {
    let mut pool = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += 32;
    }
    let bits = password.chars().count() as f64 * f64::from(pool.max(1)).log2();
    let score = if bits < 40.0 {
        0
    } else if bits < 55.0 {
        1
    } else if bits < 75.0 {
        2
    } else if bits < 95.0 {
        3
    } else {
        4
    };
    Estimate { score, label: label_for(score), summary: format!("About {:.0} bits", bits) }
}

fn label_for(score: u8) -> &'static str {
    match score {
        0 => "Very weak",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Very strong",
    }
}

fn color_for(score: u8) -> Color {
    match score {
        0 | 1 => Color::Red,
        2 => Color::Yellow,
        3 => Color::Cyan,
        _ => Color::Green,
    }
}

/// Draws the strength meter bar inside `area`.
pub fn render_bar(f: &mut Frame, area: Rect, password: &str, context: &[&str]) {
    let block = Block::default().title("Password Strength").borders(Borders::ALL);
    let Some(estimate) = evaluate(password, context) else {
        let empty = Paragraph::new("Type a password to see its strength estimate")
            .style(Style::default().fg(Color::DarkGray))
            .block(block);
        f.render_widget(empty, area);
        return;
    };

    let filled = usize::from(estimate.score) + 1;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(5 - filled));
    let color = color_for(estimate.score);
    let line = Line::from(vec![
        Span::styled(format!("[{bar}] {} ", estimate.label), Style::default().fg(color).add_modifier(Modifier::BOLD)),
        Span::styled(format!("({})", estimate.summary), Style::default().fg(Color::Gray)),
    ]);
    f.render_widget(Paragraph::new(line).block(block), area);
}
