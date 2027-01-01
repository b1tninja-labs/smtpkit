//! One-click unsubscription (RFC 8058) on list mail: what a configured list address submits is given
//! `List-Unsubscribe` with a URI of its own for its one recipient, and `List-Unsubscribe-Post`, and is taken only if
//! it can be DKIM signed with both covered (section 4).
//!
//! **This server serves no HTTPS.** The URI is the operator's: whatever answers it reads the token with
//! [`unsubscribe_address`], takes the recipient off the list, and keeps the rules of RFC 8058 section 3.1.

use smtpkit::Recipient;
use smtpkit::dmarc::author_mailboxes;

use crate::extras::ListSettings;
use crate::policy::Settings;
use crate::seal::Sealer;

/// What a token is sealed for.
const PURPOSE: &str = "unsubscribe";
/// The longest recipient a token holds: the 256 octets of a path (RFC 5321 section 4.5.3.1.3) without brackets.
const MAX_RECIPIENT: usize = 254;
/// The names DKIM signs once more than they occur, so that none can be added above the signed one.
pub(crate) const OVERSIGNED: &[&str] = &["List-Unsubscribe", "List-Unsubscribe-Post"];

/// The list whose address the `From` field of `head` names, if any does.
pub(crate) fn list_of<'a>(lists: &'a [ListSettings], head: &[u8]) -> Option<&'a ListSettings> {
    if lists.is_empty() {
        return None;
    }
    let from = author_mailboxes(head).ok()?;
    lists.iter().find(|list| {
        from.iter().any(|m| {
            m.local.eq_ignore_ascii_case(list.address.local()) && m.domain == list.address.domain()
        })
    })
}

/// Whether the header section of `head` has a field of this name.
fn has_field(head: &[u8], name: &str) -> bool {
    head.split(|&b| b == b'\n')
        .take_while(|line| !matches!(*line, b"" | b"\r"))
        .filter_map(|line| {
            let colon = line.iter().position(|&b| b == b':')?;
            Some(line[..colon].trim_ascii_end())
        })
        .any(|field| field.eq_ignore_ascii_case(name.as_bytes()))
}

/// The two fields to add to a message of `list`, or the reply that refuses it.
///
/// One recipient a message, because the URI says who is to be taken off (section 3.1).
pub(crate) fn fields(
    sealer: &Sealer,
    list: &ListSettings,
    recipients: &[Recipient],
    head: &[u8],
) -> Result<String, (u16, &'static str)> {
    let [recipient] = recipients else {
        return Err((554, "5.5.3 List mail goes to one recipient a message"));
    };
    if OVERSIGNED.iter().any(|name| has_field(head, name)) {
        return Err((554, "5.6.0 This server writes the List-Unsubscribe fields"));
    }
    let recipient = recipient.to_string();
    if recipient.len() > MAX_RECIPIENT {
        return Err((554, "5.1.3 Recipient too long for list mail"));
    }
    let token = sealer
        .seal(PURPOSE, &format!("{}\n{recipient}", list.address))
        .ok_or((451, "4.3.0 Local error"))?;
    Ok(format!(
        "List-Unsubscribe: <{}{token}>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        list.url
    ))
}

/// Who a token takes off which list: the list address and the recipient. `uri` is the whole URI, or the token alone.
///
/// # Errors
///
/// A text saying why: the key cannot be read, or the token was not made with it.
pub fn unsubscribe_address(settings: &Settings, uri: &str) -> Result<(String, String), String> {
    let path = settings.extras.seal_key.as_ref().ok_or("no seal-key")?;
    let sealer = Sealer::load(path)?;
    let token = settings
        .extras
        .lists
        .iter()
        .find_map(|list| uri.strip_prefix(list.url.as_str()))
        .unwrap_or(uri);
    let text = sealer.open(PURPOSE, token);
    text.as_deref()
        .and_then(|t| t.split_once('\n'))
        .map(|(list, recipient)| (list.to_owned(), recipient.to_owned()))
        .ok_or_else(|| "not a token of this server".to_owned())
}

#[cfg(test)]
mod tests {
    use smtpkit::Mailbox;

    use super::*;
    use crate::Account;
    use crate::seal::test_sealer;

    fn lists() -> Vec<ListSettings> {
        vec![ListSettings {
            address: Account::new("news", "example.org").unwrap(),
            url: "https://example.org/u/".into(),
        }]
    }

    fn to(address: &str) -> Recipient {
        Recipient::Mailbox(Mailbox::parse(address).unwrap())
    }

    #[test]
    fn list_mail_is_known_by_its_from_field() {
        let lists = lists();
        for from in [
            "News <news@example.org>",
            "NEWS@EXAMPLE.ORG",
            "a@example.net, news@example.org",
        ] {
            let head = format!("From: {from}\r\n\r\n");
            assert!(list_of(&lists, head.as_bytes()).is_some(), "{from}");
        }
        for head in [
            "From: alice@example.org\r\n\r\n",
            "From: news@example.org.evil.test\r\n\r\n",
            "From: \"news@example.org\" <alice@example.org>\r\n\r\n",
            "Subject: s\r\n\r\nFrom: news@example.org\r\n",
        ] {
            assert!(list_of(&lists, head.as_bytes()).is_none(), "{head}");
        }
        assert!(list_of(&[], b"From: news@example.org\r\n\r\n").is_none());
    }

    #[test]
    fn a_message_that_cannot_carry_one_uri_of_its_own_is_refused() {
        let (sealer, list) = (test_sealer('1'), &lists()[0]);
        let head = b"From: news@example.org\r\n\r\n";
        let one = [to("carol@remote.example")];
        let made = fields(&sealer, list, &one, head).unwrap();
        assert!(made.starts_with("List-Unsubscribe: <https://example.org/u/"));
        assert!(made.ends_with(">\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"));
        assert!(!made.contains("carol"), "{made}");

        let two = [to("carol@remote.example"), to("dan@remote.example")];
        for recipients in [&two[..], &[]] {
            assert_eq!(fields(&sealer, list, recipients, head).unwrap_err().0, 554);
        }
        for own in [
            "list-unsubscribe: <mailto:a@b.test>",
            "List-Unsubscribe-Post : x",
        ] {
            let head = format!("From: news@example.org\r\n{own}\r\n\r\n");
            assert_eq!(
                fields(&sealer, list, &one, head.as_bytes()).unwrap_err().0,
                554
            );
        }
        // In the body it is only text.
        let head = b"From: news@example.org\r\n\r\nList-Unsubscribe: x\r\n";
        assert!(fields(&sealer, list, &one, head).is_ok());
    }

    #[test]
    fn the_longest_field_stays_within_a_line() {
        let list = ListSettings {
            address: Account::new(&"l".repeat(64), &format!("{}.org", "d".repeat(63))).unwrap(),
            url: format!("https://e.org/{}", "p".repeat(186)),
        };
        let long = format!(
            "{}@{}.{}.{}.example",
            "r".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(50)
        );
        assert!(long.len() <= MAX_RECIPIENT && long.len() > 240);
        let made = fields(&test_sealer('1'), &list, &[to(&long)], b"\r\n").unwrap();
        assert!(made.lines().all(|l| l.len() <= 998), "{made}");
    }
}
