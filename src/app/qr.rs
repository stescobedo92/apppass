//! QR codes: reading the one that a site shows to set up its one-time codes, from a picture of
//! it, and drawing one with characters for a phone to read from the terminal.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use qrcode::{Color, EcLevel, QrCode};
use zeroize::Zeroizing;

/// Most memory that a picture can take once it is decoded. A screenshot of the largest screens
/// there are takes half of it; the size that a small file says that it has can be anything.
const MAX_PICTURE_BYTES: usize = 256 * 1024 * 1024;
/// Squares that a QR code needs around it to be found.
const MARGIN: usize = 4;
/// Black over white, whatever the colours of the terminal are.
const COLOURS: (&str, &str) = ("\u{1b}[38;5;16;48;5;231m", "\u{1b}[0m");

/// The link of the one-time codes (`otpauth://`) that a QR code in the PNG picture at `path`
/// has.
///
/// # Errors
///
/// [`AppError::File`] if the file cannot be read; [`AppError::InvalidInput`] if it is not a PNG
/// picture, or does not have the link of exactly one account.
pub fn link_in_picture(path: &str) -> AppResult<Zeroizing<String>> {
    let shown = printable(path);
    let refused = |why: &str| Err(AppError::InvalidInput(format!("'{shown}' {why}")));
    let picture = Picture::read(path)?;

    let mut links: Vec<Zeroizing<String>> = Vec::new();
    let (mut found, mut several_accounts) = (false, false);
    // A page with a dark theme can have it with light squares over a dark background.
    for light_on_dark in [false, true] {
        for text in picture.codes(light_on_dark) {
            found = true;
            let starts_with = |start: &str| text.get(..start.len()).is_some_and(|is| is.eq_ignore_ascii_case(start));
            several_accounts |= starts_with("otpauth-migration://");
            if starts_with("otpauth://") && !links.contains(&text) {
                links.push(text);
            }
        }
    }
    match links.len() {
        1 => Ok(links.remove(0)),
        0 if several_accounts => refused(
            "is an export of Google Authenticator, which can have several accounts and is not understood: ask the \
             site for a code of this account",
        ),
        0 if found => refused("has a QR code, but it is not to set up one-time codes"),
        0 => refused("has no QR code that can be read: take a screenshot with the whole code and some room around it"),
        _ => refused("has more than one QR code to set up one-time codes: leave in it only the one of this account"),
    }
}

/// A picture in shades of grey.
struct Picture {
    width: usize,
    height: usize,
    /// From 0, black, to 255, one for each pixel.
    light: Zeroizing<Vec<u8>>,
}

impl Picture {
    fn read(path: &str) -> AppResult<Self> {
        let not_a_picture = || {
            AppError::InvalidInput(format!(
                "'{}' is not a PNG picture that can be read, which is what a screenshot is saved as",
                printable(path)
            ))
        };
        let too_big = || AppError::InvalidInput(format!("the picture in '{}' is too big", printable(path)));
        let failed = |error| match error {
            png::DecodingError::IoError(error) if error.kind() != std::io::ErrorKind::UnexpectedEof => {
                AppError::file(path, error)
            }
            png::DecodingError::LimitsExceeded => too_big(),
            _ => not_a_picture(),
        };

        let file = std::fs::File::open(path).map_err(|error| AppError::file(path, error))?;
        let limits = png::Limits { bytes: MAX_PICTURE_BYTES };
        let mut decoder = png::Decoder::new_with_limits(std::io::BufReader::new(file), limits);
        decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut reader = decoder.read_info().map_err(failed)?;
        let size = reader.output_buffer_size().filter(|size| *size <= MAX_PICTURE_BYTES).ok_or_else(too_big)?;
        let mut pixels = Zeroizing::new(vec![0; size]);
        let frame = reader.next_frame(&mut pixels).map_err(failed)?;

        let grey = |red: u8, green: u8, blue: u8| {
            ((u32::from(red) * 299 + u32::from(green) * 587 + u32::from(blue) * 114) / 1000) as u8
        };
        // What is transparent is seen over a white page.
        let over_white = |light: u8, opacity: u8| {
            ((u32::from(light) * u32::from(opacity) + 255 * (255 - u32::from(opacity))) / 255) as u8
        };
        let pixels = &pixels[..frame.buffer_size()];
        let light: Vec<u8> = match frame.color_type {
            png::ColorType::Grayscale => pixels.to_vec(),
            png::ColorType::GrayscaleAlpha => {
                pixels.as_chunks().0.iter().map(|[light, opacity]| over_white(*light, *opacity)).collect()
            }
            png::ColorType::Rgb => pixels.as_chunks().0.iter().map(|[r, g, b]| grey(*r, *g, *b)).collect(),
            png::ColorType::Rgba => {
                pixels.as_chunks().0.iter().map(|[r, g, b, opacity]| over_white(grey(*r, *g, *b), *opacity)).collect()
            }
            png::ColorType::Indexed => return Err(not_a_picture()),
        };
        let (width, height) = (frame.width as usize, frame.height as usize);
        if light.len() != width * height {
            return Err(not_a_picture());
        }
        Ok(Self { width, height, light: Zeroizing::new(light) })
    }

    /// What the QR codes in it say.
    fn codes(&self, light_on_dark: bool) -> Vec<Zeroizing<String>> {
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(self.width, self.height, |x, y| {
            let light = self.light[y * self.width + x];
            if light_on_dark {
                255 - light
            } else {
                light
            }
        });
        image
            .detect_grids()
            .iter()
            .filter_map(|grid| grid.decode().ok())
            .map(|(_, text)| Zeroizing::new(text))
            .collect()
    }
}

/// A QR code with `text`, drawn with characters: each one is two squares, one over the other.
///
/// With `colours` it is black over white with the codes that terminals understand. Without them
/// the characters are the light squares, as a terminal with a dark background needs.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it does not fit in a QR code.
pub fn drawn(text: &str, colours: bool) -> AppResult<Zeroizing<String>> {
    let code = QrCode::with_error_correction_level(text, EcLevel::L)
        .map_err(|_| AppError::InvalidInput("it is too long for a QR code".to_string()))?;
    let side = code.width() + 2 * MARGIN;
    let dark = |x: usize, y: usize| {
        let inside = |at: usize| at.checked_sub(MARGIN).filter(|at| *at < code.width());
        inside(x).zip(inside(y)).is_some_and(|at| code[at] == Color::Dark)
    };

    // Reserved whole, so that no part of it stays behind where it was before it grew.
    let line = side * '█'.len_utf8() + COLOURS.0.len() + COLOURS.1.len() + 1;
    let mut drawing = Zeroizing::new(String::with_capacity(line * side.div_ceil(2)));
    for y in (0..side).step_by(2) {
        if colours {
            drawing.push_str(COLOURS.0);
        }
        for x in 0..side {
            // The character is what is dark if there are colours, and what is light if not.
            drawing.push(match (dark(x, y) == colours, dark(x, y + 1) == colours) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        if colours {
            drawing.push_str(COLOURS.1);
        }
        drawing.push('\n');
    }
    Ok(drawing)
}

/// What a phone joins the wireless network called `network` with.
pub fn wifi(network: &str, password: &str) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(2 * (network.len() + password.len()) + 32));
    let mut push = |value: &str, special: bool| {
        for character in value.chars() {
            if special && matches!(character, '\\' | ';' | ',' | ':' | '"') {
                text.push('\\');
            }
            text.push(character);
        }
    };
    push("WIFI:T:WPA;S:", false);
    push(network, true);
    push(";P:", false);
    push(password, true);
    push(";;", false);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;
    use crate::app::teststore::TempPath;
    use qrcode::{Color, QrCode};

    const LINK: &str = "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=GitHub";
    const ANOTHER: &str = "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const BLACK: [u8; 4] = [0, 0, 0, 255];
    const WHITE: [u8; 4] = [255, 255, 255, 255];

    /// A PNG with a QR code for each of `texts`, side by side, on a page of `light`.
    fn picture(texts: &[&str], dark: [u8; 4], light: [u8; 4]) -> TempPath {
        const SCALE: usize = 4;
        const MARGIN: usize = 10;
        let codes: Vec<QrCode> = texts.iter().map(|text| QrCode::new(text).unwrap()).collect();
        let side = codes.iter().map(QrCode::width).max().unwrap_or(20) + 2 * MARGIN;
        let (width, height) = (side * SCALE * codes.len().max(1), side * SCALE);
        let mut pixels = Vec::new();
        for y in 0..height {
            for x in 0..width {
                let (code, x, y) = (x / (side * SCALE), x / SCALE % side, y / SCALE);
                let is_dark = codes.get(code).is_some_and(|code| {
                    let inside = |at: usize| at.checked_sub(MARGIN).filter(|at| *at < code.width());
                    inside(x).zip(inside(y)).is_some_and(|at| code[at] == Color::Dark)
                });
                pixels.extend(if is_dark { dark } else { light });
            }
        }
        save(width as u32, height as u32, png::ColorType::Rgba, &pixels)
    }

    fn save(width: u32, height: u32, colour: png::ColorType, pixels: &[u8]) -> TempPath {
        let path = TempPath::new("qr");
        let mut encoder = png::Encoder::new(std::fs::File::create(path.as_str()).unwrap(), width, height);
        encoder.set_color(colour);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.write_header().unwrap().write_image_data(pixels).unwrap();
        path
    }

    #[test]
    fn the_link_is_read_from_a_screenshot() {
        assert_eq!(*link_in_picture(picture(&[LINK], BLACK, WHITE).as_str()).unwrap(), LINK);
    }

    #[test]
    fn it_is_read_from_a_dark_page_and_from_a_picture_with_no_background() {
        assert_eq!(*link_in_picture(picture(&[LINK], WHITE, [13, 17, 23, 255]).as_str()).unwrap(), LINK);
        assert_eq!(*link_in_picture(picture(&[LINK], BLACK, [0, 0, 0, 0]).as_str()).unwrap(), LINK);
        assert_eq!(*link_in_picture(picture(&[LINK], [36, 41, 47, 255], WHITE).as_str()).unwrap(), LINK);
    }

    #[test]
    fn what_is_not_the_link_of_one_account_is_refused() {
        let why = |texts: &[&str]| match link_in_picture(picture(texts, BLACK, WHITE).as_str()) {
            Err(AppError::InvalidInput(why)) => why,
            other => panic!("{texts:?}: {other:?}"),
        };

        assert!(why(&[]).contains("no QR code"));
        assert!(why(&["https://example.com/?secret=s3cret"]).contains("not to set up one-time codes"));
        assert!(!why(&["https://example.com/?secret=s3cret"]).contains("s3cret"), "it is not said what it has");
        assert!(why(&[LINK, ANOTHER]).contains("more than one"));
        assert!(why(&["otpauth-migration://offline?data=CjEKCkhlbGxvId"]).contains("Google Authenticator"));
        // The one of the same picture that is of something else does not matter.
        assert_eq!(*link_in_picture(picture(&["hello", LINK], BLACK, WHITE).as_str()).unwrap(), LINK);
    }

    #[test]
    fn a_file_that_is_not_a_picture_or_is_too_big_is_refused() {
        let not_a_picture = TempPath::new("not-a-picture");
        std::fs::write(not_a_picture.as_str(), "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(matches!(link_in_picture(not_a_picture.as_str()), Err(AppError::InvalidInput(_))));

        // Four bytes say that it is of 60000 by 60000, and there is nothing after.
        let huge = save(1, 1, png::ColorType::Grayscale, &[0]);
        let mut bytes = std::fs::read(huge.as_str()).unwrap();
        bytes[16..24].copy_from_slice(&[0, 0, 0xEA, 0x60, 0, 0, 0xEA, 0x60]);
        let mut crc = checksum(&bytes[12..29]);
        bytes[29..33].swap_with_slice(&mut crc);
        std::fs::write(huge.as_str(), bytes).unwrap();
        assert!(matches!(link_in_picture(huge.as_str()), Err(AppError::InvalidInput(why)) if why.contains("too big")));

        assert!(matches!(link_in_picture("/this/is/not/there.png"), Err(AppError::File { .. })));
    }

    /// The checksum of a chunk of a PNG.
    fn checksum(bytes: &[u8]) -> [u8; 4] {
        let mut crc = u32::MAX;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { crc >> 1 ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        (!crc).to_be_bytes()
    }

    /// What a phone that looks at a terminal reads: `light` says which halves of a character
    /// are light.
    fn seen(drawing: &str, light: impl Fn(char) -> (bool, bool)) -> String {
        let mut rows: Vec<Vec<bool>> = Vec::new();
        for line in drawing.lines() {
            let halves: Vec<(bool, bool)> = line.chars().map(&light).collect();
            rows.push(halves.iter().map(|half| half.0).collect());
            rows.push(halves.iter().map(|half| half.1).collect());
        }
        let width = rows[0].len();
        assert!(rows.iter().all(|row| row.len() == width), "it is a rectangle");
        let edge = |row: &Vec<bool>| row.iter().all(|light| *light);
        assert!(rows[..4].iter().all(edge) && rows[rows.len() - 3..].iter().all(edge), "with a margin");
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(width * 4, rows.len() * 4, |x, y| {
            if rows[y / 4][x / 4] {
                255
            } else {
                0
            }
        });
        image.detect_grids()[0].decode().unwrap().1
    }

    #[test]
    fn what_is_drawn_is_read_as_it_was() {
        for text in ["s3cret", "ñandú €uro 🔑 \"quoted\"", &"x".repeat(500)] {
            // As most terminals are: light characters over a dark background.
            let plain = drawn(text, false).unwrap();
            let read = seen(&plain, |c| match c {
                '█' => (true, true),
                '▀' => (true, false),
                '▄' => (false, true),
                ' ' => (false, false),
                other => panic!("{other:?}"),
            });
            assert_eq!(read, text);

            // With its own colours it does not depend on those of the terminal.
            let coloured = drawn(text, true).unwrap();
            let (start, end) = ("\u{1b}[38;5;16;48;5;231m", "\u{1b}[0m");
            assert!(coloured.lines().all(|line| line.starts_with(start) && line.ends_with(end)));
            let read = seen(&coloured.replace(start, "").replace(end, ""), |c| match c {
                '█' => (false, false),
                '▀' => (false, true),
                '▄' => (true, false),
                ' ' => (true, true),
                other => panic!("{other:?}"),
            });
            assert_eq!(read, text);
        }
        assert!(matches!(drawn(&"x".repeat(3000), false), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn the_name_and_the_password_of_a_network_cannot_be_mistaken_for_something_else() {
        assert_eq!(*wifi("Home", "correct horse"), "WIFI:T:WPA;S:Home;P:correct horse;;");
        assert_eq!(*wifi("a;b:c", r#"1,2\3"4"#), r#"WIFI:T:WPA;S:a\;b\:c;P:1\,2\\3\"4;;"#);
    }
}
