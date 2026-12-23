//! Choosing an application from a list when a command did not name one: `apppass get`.
//!
//! It is drawn on standard error, a few lines below the command, so that what the command
//! prints can still be captured, and it leaves nothing behind.

use crate::app::display::printable;
use crate::app::index::Record;
use crate::app::search;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, Print, SetAttribute};
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode, Clear, ClearType};
use crossterm::{cursor, execute, queue};
use std::io::{self, Write};
use std::time::{Duration, Instant};

/// Most applications shown at the same time.
const MOST_SHOWN: usize = 10;

/// How the choice ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    Chosen(String),
    GaveUp,
    /// Nobody pressed a key for as long as the auto-lock setting says. The list shows what is
    /// in a vault that is open, so it does not stay there.
    LeftAlone,
}

/// The list with what has been typed to narrow it.
struct Picker {
    records: Vec<Record>,
    typed: String,
    /// Which of the ones found is selected.
    selected: usize,
}

impl Picker {
    fn new(records: Vec<Record>) -> Self {
        Self { records, typed: String::new(), selected: 0 }
    }

    /// The applications that what was typed finds: first the ones whose name starts with it,
    /// then the ones that have it in their name, and then the ones that have it elsewhere. If
    /// there is none, the ones with a similar name.
    fn found(&self) -> Vec<&Record> {
        let typed = self.typed.trim().to_lowercase();
        let mut found: Vec<&Record> =
            self.records.iter().filter(|record| search::matches(record, &self.typed)).collect();
        found.sort_by_key(|record| {
            let name = record.name.to_lowercase();
            (!name.starts_with(&typed), !name.contains(&typed))
        });
        if !found.is_empty() {
            return found;
        }
        let similar = search::closest(self.records.iter().map(|record| record.name.as_str()), &self.typed);
        similar.into_iter().filter_map(|name| self.records.iter().find(|record| record.name == name)).collect()
    }

    fn handle(&mut self, key: KeyEvent) -> Option<Ending> {
        let found = self.found().len();
        match key.code {
            KeyCode::Esc => return Some(Ending::GaveUp),
            KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => return Some(Ending::GaveUp),
            KeyCode::Enter => {
                return self.found().get(self.selected).map(|record| Ending::Chosen(record.name.clone()));
            }
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => self.selected = (self.selected + 1).min(found.saturating_sub(1)),
            KeyCode::Backspace => {
                self.typed.pop();
                self.selected = 0;
            }
            // On some keyboards AltGr, which is how they write `@`, arrives as Ctrl and Alt.
            KeyCode::Char(typed)
                if !key.modifiers.contains(KeyModifiers::CONTROL) || key.modifiers.contains(KeyModifiers::ALT) =>
            {
                self.typed.push(typed);
                self.selected = 0;
            }
            _ => {}
        }
        None
    }

    /// What to draw in `width` columns and at most `height` lines, and which of the lines is
    /// the selected one.
    fn lines(&self, width: usize, height: usize) -> (Vec<String>, Option<usize>) {
        let found = self.found();
        let room = height.saturating_sub(2).clamp(1, MOST_SHOWN);
        // The selected one is always among the ones shown.
        let first = (self.selected + 1).saturating_sub(room);
        let mut lines = vec![format!("Which one? {}", printable(&self.typed))];
        lines.extend(found.iter().skip(first).take(room).map(|record| {
            let mut line = format!("  {}", printable(&record.name));
            if !record.details.username.is_empty() {
                line.push_str(&format!("  {}", printable(&record.details.username)));
            }
            if !record.details.tags.is_empty() {
                line.push_str(&format!("  [{}]", printable(&record.details.tags.join(", "))));
            }
            line
        }));
        let shown = lines.len() - 1;
        lines.push(match (shown, found.len()) {
            (0, _) => "Nothing matches. Esc gives up".to_string(),
            (shown, all) if shown < all => format!("{shown} of {all}. Type to search, Enter to choose, Esc to give up"),
            _ => "Type to search, Enter to choose, Esc to give up".to_string(),
        });
        let lines = lines.into_iter().map(|line| cut(&line, width)).collect();
        (lines, (shown > 0).then_some(1 + self.selected - first))
    }
}

/// The beginning of `line` that fits in `width` columns: a line that wrapped would take two.
fn cut(line: &str, width: usize) -> String {
    let columns = |text: &str| ratatui::text::Span::raw(text).width();
    let mut kept = String::new();
    for character in line.chars() {
        kept.push(character);
        if columns(&kept) >= width {
            kept.pop();
            break;
        }
    }
    kept
}

/// The terminal while there is a list on it. Dropping it takes the list away, however it ends.
struct Drawn {
    lines: usize,
}

impl Drawn {
    /// Back to the beginning of what was drawn, which is removed.
    fn clear(&mut self) -> io::Result<()> {
        let mut screen = io::stderr();
        queue!(screen, cursor::MoveToColumn(0))?;
        if self.lines > 1 {
            queue!(screen, cursor::MoveUp((self.lines - 1) as u16))?;
        }
        self.lines = 0;
        queue!(screen, Clear(ClearType::FromCursorDown))
    }

    fn draw(&mut self, picker: &Picker) -> io::Result<()> {
        let (width, height) = terminal::size().unwrap_or((80, 24));
        let (lines, selected) = picker.lines(width.into(), height.into());
        self.clear()?;
        let mut screen = io::stderr();
        for (number, line) in lines.iter().enumerate() {
            if number > 0 {
                queue!(screen, Print("\r\n"))?;
            }
            let look = if Some(number) == selected { Attribute::Reverse } else { Attribute::Reset };
            queue!(screen, SetAttribute(look), Print(line), SetAttribute(Attribute::Reset))?;
        }
        self.lines = lines.len();
        screen.flush()
    }
}

impl Drop for Drawn {
    fn drop(&mut self) {
        let _ = self.clear();
        let _ = execute!(io::stderr(), cursor::Show);
        let _ = disable_raw_mode();
    }
}

/// Lets the user choose one of `records`, unless `limit` goes by without a key being pressed.
pub fn pick(records: Vec<Record>, limit: Option<Duration>) -> io::Result<Ending> {
    enable_raw_mode()?;
    let mut drawn = Drawn { lines: 0 };
    execute!(io::stderr(), cursor::Hide)?;
    choose(
        Picker::new(records),
        limit,
        |picker| drawn.draw(picker),
        |left| match left {
            Some(left) if !event::poll(left)? => Ok(None),
            _ => event::read().map(Some),
        },
    )
}

/// Shows the list with `show`, each time that `next` brings something, until the choice ends.
/// `next` waits as long as it is told to and brings nothing if nothing happens.
fn choose(
    mut picker: Picker,
    limit: Option<Duration>,
    mut show: impl FnMut(&Picker) -> io::Result<()>,
    mut next: impl FnMut(Option<Duration>) -> io::Result<Option<Event>>,
) -> io::Result<Ending> {
    let mut last_key = Instant::now();
    loop {
        show(&picker)?;
        let left = limit.map(|limit| limit.saturating_sub(last_key.elapsed()));
        if left == Some(Duration::ZERO) {
            return Ok(Ending::LeftAlone);
        }
        if let Some(Event::Key(key)) = next(left)? {
            last_key = Instant::now();
            let ending = if key.kind == KeyEventKind::Release { None } else { picker.handle(key) };
            if let Some(ending) = ending {
                return Ok(ending);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;

    fn picker() -> Picker {
        let mut records: Vec<Record> =
            ["bank", "github", "gmail", "old mail", "work"].map(|name| Record::new(name, Kind::Auto)).to_vec();
        records[4].details.username = "me@gmail.example".to_string();
        records[4].details.tags = vec!["office".to_string()];
        Picker::new(records)
    }

    fn typing(picker: &mut Picker, text: &str) {
        for character in text.chars() {
            assert_eq!(picker.handle(KeyEvent::from(KeyCode::Char(character))), None);
        }
    }

    fn found(picker: &Picker) -> Vec<&str> {
        picker.found().iter().map(|record| record.name.as_str()).collect()
    }

    #[test]
    fn typing_narrows_the_list_and_the_best_ones_come_first() {
        let mut picker = picker();
        assert_eq!(found(&picker).len(), 5, "nothing typed yet: everything");

        typing(&mut picker, "mail");
        assert_eq!(found(&picker), ["gmail", "old mail", "work"], "by name first, then by what is recorded");
        picker.typed.clear();
        typing(&mut picker, "G");
        assert_eq!(found(&picker)[..2], ["github", "gmail"]);
    }

    #[test]
    fn a_mistyped_name_still_finds_the_ones_that_look_like_it() {
        let mut picker = picker();
        typing(&mut picker, "gmial");
        assert_eq!(found(&picker), ["gmail"]);
        typing(&mut picker, "zzzzz");
        assert!(found(&picker).is_empty());
        assert_eq!(picker.handle(KeyEvent::from(KeyCode::Enter)), None, "there is nothing to choose");
    }

    #[test]
    fn the_selected_one_is_chosen_and_the_selection_stays_within_the_list() {
        let mut picker = picker();
        for _ in 0..10 {
            picker.handle(KeyEvent::from(KeyCode::Down));
        }
        assert_eq!(picker.handle(KeyEvent::from(KeyCode::Enter)), Some(Ending::Chosen("work".to_string())));
        picker.handle(KeyEvent::from(KeyCode::Up));
        assert_eq!(picker.handle(KeyEvent::from(KeyCode::Enter)), Some(Ending::Chosen("old mail".to_string())));
        typing(&mut picker, "b");
        assert_eq!(
            picker.handle(KeyEvent::from(KeyCode::Enter)),
            Some(Ending::Chosen("bank".to_string())),
            "typing goes back to the first"
        );
    }

    #[test]
    fn it_can_be_given_up() {
        assert_eq!(picker().handle(KeyEvent::from(KeyCode::Esc)), Some(Ending::GaveUp));
        let interrupt = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(picker().handle(interrupt), Some(Ending::GaveUp));
    }

    #[test]
    fn a_list_that_nobody_touches_is_closed_after_the_auto_lock_time() {
        let limit = Duration::from_millis(60);
        let mut waits = Vec::new();

        let ending = choose(
            picker(),
            Some(limit),
            |_| Ok(()),
            |left| {
                waits.push(left);
                assert!(waits.len() < 10, "it has to end: {waits:?}");
                match waits.len() {
                    // A key counts, and the terminal changing its size does not.
                    1 => Ok(Some(Event::Key(KeyEvent::from(KeyCode::Down)))),
                    2 => {
                        std::thread::sleep(limit / 3);
                        Ok(Some(Event::Resize(80, 24)))
                    }
                    _ => {
                        std::thread::sleep(left.unwrap_or(limit));
                        Ok(None)
                    }
                }
            },
        );

        assert_eq!(ending.unwrap(), Ending::LeftAlone);
        // On a busy computer the pause can take all of the time that was left, and there is no
        // third wait. If the change of size counted there would be one, with all the time again.
        assert!(waits.get(2).is_none_or(|left| left.unwrap() <= limit * 2 / 3), "{waits:?}");
    }

    #[test]
    fn without_auto_lock_the_list_waits_for_as_long_as_it_takes() {
        let ending = choose(
            picker(),
            None,
            |_| Ok(()),
            |left| {
                assert_eq!(left, None);
                Ok(Some(Event::Key(KeyEvent::from(KeyCode::Enter))))
            },
        );
        assert_eq!(ending.unwrap(), Ending::Chosen("bank".to_string()));
    }

    #[test]
    fn what_is_drawn_fits_and_always_has_the_selected_one() {
        let mut picker = Picker::new((0..40).map(|n| Record::new(&format!("entry-{n:02}"), Kind::Auto)).collect());
        for _ in 0..25 {
            picker.handle(KeyEvent::from(KeyCode::Down));
        }

        let (lines, selected) = picker.lines(30, 8);

        assert_eq!(lines.len(), 8);
        assert!(lines.iter().all(|line| line.chars().count() < 30), "{lines:?}");
        assert_eq!(lines[selected.unwrap()].trim(), "entry-25");
    }

    #[test]
    fn what_is_recorded_is_drawn_harmlessly() {
        let mut record = Record::new("evil\u{1b}[2J", Kind::Auto);
        record.details.username = "日本語のとても長い名前".to_string();
        let picker = Picker::new(vec![record]);

        let (lines, _) = picker.lines(20, 10);

        assert!(!lines.concat().contains('\u{1b}'));
        assert!(lines.iter().all(|line| ratatui::text::Span::raw(line.as_str()).width() < 20), "{lines:?}");
    }
}
