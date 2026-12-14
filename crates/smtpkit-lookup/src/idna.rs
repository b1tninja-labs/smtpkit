//! Internationalized domain names as the DNS knows them (RFC 8616): a U-label becomes its A-label.
//!
//! The label is lower-cased and encoded with Punycode (RFC 3492). It is not otherwise checked against IDNA2008:
//! the tests of RFC 5891 section 5.4 need the Unicode tables, so a string that is no U-label becomes a name that
//! nobody can have registered, rather than being refused.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

/// The longest name, in presentation format without the trailing dot.
const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// The domain as lower-case A-labels without a trailing dot, or `None` if it cannot be a name: an empty or
/// over-long label, an ASCII character other than a letter, digit, `-` or `_`, white space, a control character, a
/// dot other than `.`, or a non-ASCII label with `--` as its third and fourth characters.
#[must_use]
pub fn to_ascii(domain: &str) -> Option<String> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    // A U-label is at most four octets a character, so nothing longer can become a name.
    if domain.len() > MAX_NAME * 4 {
        return None;
    }
    let mut out = String::new();
    for label in domain.split('.') {
        if !out.is_empty() {
            out.push('.');
        }
        let start = out.len();
        if label
            .chars()
            .any(|c| c.is_ascii() && !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        {
            return None;
        }
        if label.is_ascii() {
            out.push_str(&label.to_ascii_lowercase());
        } else {
            // The other full stops are mapped to `.` or refused before IDNA sees a label; here they are refused.
            let dot = |c| matches!(c, '\u{3002}' | '\u{ff0e}' | '\u{ff61}');
            if label
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || dot(c))
            {
                return None;
            }
            let lower: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
            if lower.len() > MAX_LABEL || lower.get(2..4) == Some(&['-', '-']) {
                return None;
            }
            out.push_str("xn--");
            out.push_str(&punycode(&lower)?);
        }
        if out.len() == start || out.len() - start > MAX_LABEL || out.len() > MAX_NAME {
            return None;
        }
    }
    Some(out)
}

/// [`to_ascii`] for a domain that has non-ASCII characters; one that is all ASCII, or that cannot be converted, is
/// given back as it is, for the caller's own rules to judge.
#[must_use]
pub fn ascii_form(domain: &str) -> Cow<'_, str> {
    match to_ascii(domain) {
        Some(converted) if !domain.is_ascii() => Cow::Owned(converted),
        _ => Cow::Borrowed(domain),
    }
}

/// Punycode encoding, RFC 3492 §6.3 with the parameters of §5.
#[allow(clippy::many_single_char_names)] // The names of RFC 3492's pseudocode.
fn punycode(input: &[char]) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;

    fn digit(value: u32) -> char {
        let value = u8::try_from(value).unwrap_or(0);
        char::from(if value < 26 {
            b'a' + value
        } else {
            b'0' + (value - 26)
        })
    }

    fn adapt(delta: u32, points: u32, first: bool) -> u32 {
        let mut delta = delta / if first { 700 } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + ((BASE - TMIN + 1) * delta) / (delta + 38)
    }

    let mut out: String = input.iter().filter(|c| c.is_ascii()).collect();
    let basic = u32::try_from(out.len()).ok()?;
    let length = u32::try_from(input.len()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut handled) = (128_u32, 0_u32, 72_u32, basic);
    while handled < length {
        let next = input
            .iter()
            .map(|&c| u32::from(c))
            .filter(|&c| c >= n)
            .min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for &c in input {
            let c = u32::from(c);
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = k.saturating_sub(bias).clamp(TMIN, TMAX);
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}
