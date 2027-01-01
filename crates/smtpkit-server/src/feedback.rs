//! Abuse feedback reports (RFC 5965) about mail this host sent on.
//!
//! Mail that leaves carries [`FIELD`], a token only this server can make, naming the submitter's account, the time
//! and the message. A report that arrives at the `feedback` address counts only when a listed reporter signed it
//! (RFC 5965 section 8.2) and the reported message, or its header section, carries such a token. What is found is
//! one log line: the message stays in the mailbox like any other, nothing else is stored, nothing is sent and
//! nothing is done to the account.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use smtpkit::dmarc::{Author, author_domain};
use smtpkit::feedback::{FeedbackError, FeedbackReport, FeedbackType};

use crate::Account;
use crate::seal::Sealer;

/// The header field that mail sent on carries.
pub(crate) const FIELD: &str = "Smtpkit-Origin";
/// What its token is sealed for.
const PURPOSE: &str = "origin";
/// The longest message read as a report. A longer one is only delivered.
pub(crate) const MAX_MESSAGE: u64 = 1 << 20;
/// Most of the reported message's fields of that name that are tried.
const MAX_TOKENS: usize = 8;

/// The field for a message of `user` that is named `id` here.
pub(crate) fn origin_field(
    sealer: &Sealer,
    user: &Account,
    id: &str,
    now: SystemTime,
) -> Option<String> {
    let seconds = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let token = sealer.seal(PURPOSE, &format!("{user}\n{seconds}\n{id}"))?;
    Some(format!("{FIELD}: {token}\r\n"))
}

/// What a report that can be acted on says. Every text in it is this host's own or a checked domain name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    /// The domain whose signature vouches for the report.
    pub reporter: String,
    /// The account that submitted the reported message.
    pub account: String,
    /// The name this host gave that message.
    pub id: String,
    /// When it was submitted, in seconds since 1970.
    pub sent: u64,
    /// What it is reported as.
    pub kind: FeedbackType,
    /// How many incidents the report stands for.
    pub incidents: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding {
    /// Some other mail.
    NotReport,
    /// A report that is not to be relied on, and why.
    Unverified(&'static str),
    Verified(Verified),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReport => f.write_str("not a feedback report"),
            Self::Unverified(why) => write!(f, "feedback report set aside: {why}"),
            Self::Verified(v) => write!(
                f,
                "feedback report from {}: {:?}, {} incident(s), about {} submitted by {} at {}",
                v.reporter, v.kind, v.incidents, v.id, v.account, v.sent
            ),
        }
    }
}

/// Whether `name` is `domain` or below it.
fn within(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|front| front.is_empty() || front.ends_with('.'))
}

/// Read `message`, which arrived with passing DKIM signatures of the domains in `signed`, as a report from one of
/// `reporters`.
pub(crate) fn examine(
    sealer: &Sealer,
    reporters: &[String],
    message: &[u8],
    signed: &[String],
) -> Finding {
    let report = match FeedbackReport::parse(message) {
        Ok(report) => report,
        Err(FeedbackError::NotFeedbackReport | FeedbackError::Mime) => return Finding::NotReport,
        // RFC 5965 section 4: what deviates from the format is ignored.
        Err(_) => return Finding::Unverified("it does not follow the format"),
    };
    // Who sent it: the author's domain, vouched for by a signature of a listed reporter at or above it.
    let Ok(from) = author_domain(Author::Header(message)) else {
        return Finding::Unverified("it has no single From domain");
    };
    let listed = |d: &String| reporters.iter().any(|r| within(d, r));
    let Some(reporter) = signed.iter().find(|d| within(&from, d) && listed(d)) else {
        return Finding::Unverified("no listed reporter signed it");
    };
    let Ok(original) = report.original_header() else {
        return Finding::Unverified("the reported message cannot be read");
    };
    let opened = original.get_all(FIELD).take(MAX_TOKENS).find_map(|field| {
        let mut token = field.value();
        token.retain(|b| !b.is_ascii_whitespace());
        sealer.open(PURPOSE, std::str::from_utf8(&token).ok()?)
    });
    let Some(opened) = opened else {
        return Finding::Unverified("the reported message is not shown to be from here");
    };
    let mut parts = opened.split('\n');
    let (Some(account), Some(sent), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
        return Finding::Unverified("the reported message is not shown to be from here");
    };
    Finding::Verified(Verified {
        reporter: reporter.clone(),
        account: account.to_owned(),
        id: id.to_owned(),
        sent: sent.parse().unwrap_or(0),
        kind: report.kind,
        incidents: report.incidents,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::seal::test_sealer;

    fn report(from: &str, original: &str) -> Vec<u8> {
        format!(
            "From: <{from}>\r\nSubject: FW: news\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=feedback-report;\r\n boundary=\"b\"\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nA complaint.\r\n\
             --b\r\nContent-Type: message/feedback-report\r\n\r\n\
             Feedback-Type: abuse\r\nUser-Agent: test/1\r\nVersion: 1\r\nIncidents: 3\r\n\r\n\
             --b\r\nContent-Type: text/rfc822-headers\r\n\r\n{original}\r\n--b--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_report_counts_only_from_a_listed_signer_about_mail_from_here() {
        let sealer = test_sealer('2');
        let alice = Account::new("alice", "example.org").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        let field = origin_field(&sealer, &alice, "abc-1", now).unwrap();
        let ours = format!("{field}Subject: news\r\n");
        let reporters = ["isp.test".to_owned()];
        let signed = |d: &str| vec![d.to_owned()];
        let good = report("abuse@fbl.isp.test", &ours);
        let examine = |message: &[u8], by: &[String]| examine(&sealer, &reporters, message, by);

        let Finding::Verified(found) = examine(&good, &signed("isp.test")) else {
            panic!("a good report");
        };
        assert_eq!(
            (found.account.as_str(), found.id.as_str(), found.sent),
            ("alice@example.org", "abc-1", 1000)
        );
        assert_eq!((found.kind, found.incidents), (FeedbackType::Abuse, 3));
        // A reporter may fold the field.
        let folded = ours.replacen(": ", ":\r\n ", 1);
        assert!(matches!(
            examine(&report("abuse@isp.test", &folded), &signed("isp.test")),
            Finding::Verified(_)
        ));

        // Unsigned, signed by another, by a domain that is not above the author's, or a lookalike.
        for by in [
            Vec::new(),
            signed("evil.test"),
            signed("other.isp.test"),
            signed("test"),
        ] {
            assert!(
                matches!(examine(&good, &by), Finding::Unverified(_)),
                "{by:?}"
            );
        }
        for from in ["abuse@evilisp.test", "abuse@isp.test.evil.test"] {
            let lookalike = report(from, &ours);
            let by = signed(from.split_once('@').unwrap().1);
            assert!(matches!(examine(&lookalike, &by), Finding::Unverified(_)));
        }
        // Mail that carries no token of this server's: none, a made-up one, another key's.
        let other = origin_field(&test_sealer('3'), &alice, "abc-1", now).unwrap();
        for original in ["Subject: news\r\n", "Smtpkit-Origin: AAAA\r\n", &other] {
            let message = report("abuse@isp.test", original);
            assert!(
                matches!(
                    examine(&message, &signed("isp.test")),
                    Finding::Unverified(_)
                ),
                "{original}"
            );
        }
    }

    #[test]
    fn hostile_and_other_messages_are_no_reports() {
        let sealer = test_sealer('2');
        let reporters = ["isp.test".to_owned()];
        let by = ["isp.test".to_owned()];
        let good = report("abuse@isp.test", "Subject: news\r\n");
        for message in [
            b"From: <a@isp.test>\r\nSubject: s\r\n\r\nHi.\r\n".to_vec(),
            Vec::new(),
            vec![0xff; 4096],
        ] {
            assert_eq!(
                examine(&sealer, &reporters, &message, &by),
                Finding::NotReport
            );
        }
        // Cut anywhere, it is never verified and nothing fails.
        for end in 0..good.len() {
            let found = examine(&sealer, &reporters, &good[..end], &by);
            assert!(!matches!(found, Finding::Verified(_)), "{end}");
        }
        // What is logged holds nothing of a message that was set aside.
        let secret = report("abuse@isp.test", "Subject: very-secret\r\n");
        let said = examine(&sealer, &reporters, &secret, &by).to_string();
        assert!(!said.contains("very-secret"), "{said}");
    }
}
