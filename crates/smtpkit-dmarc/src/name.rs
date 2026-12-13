//! Domain names as DMARC compares them: lower-case A-labels with no trailing dot.

use alloc::string::String;
use alloc::vec::Vec;

/// The longest name, in presentation format without the trailing dot.
pub(crate) const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// The comparable form of a domain name, or `None` if it is not one. A U-label is converted to its A-label
/// (RFC 9989 §5.3.1); it is lower-cased but not otherwise normalized.
pub(crate) fn normalize(domain: &str) -> Option<String> {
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
            if label.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return None;
            }
            let lower: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
            if lower.len() > MAX_LABEL {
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

/// The number of labels in a normalized name.
pub(crate) fn labels(name: &str) -> usize {
    name.split('.').count()
}

/// The last `count` labels of a normalized name, or all of it if it has no more than that.
pub(crate) fn suffix(name: &str, count: usize) -> &str {
    match name.rmatch_indices('.').nth(count.saturating_sub(1)) {
        Some((dot, _)) => &name[dot + 1..],
        None => name,
    }
}

/// Whether `name` is `ancestor` or a name below it.
pub(crate) fn is_within(name: &str, ancestor: &str) -> bool {
    name.strip_suffix(ancestor)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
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
