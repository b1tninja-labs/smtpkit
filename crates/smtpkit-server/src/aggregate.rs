//! DMARC aggregate reports (RFC 9990) about the mail that arrives here: what the checks found is counted for a UTC
//! day, and at its end each Policy Domain that asked for a report is sent one, DKIM signed, through the smarthost's
//! queue or to a mailbox here.
//!
//! **What is kept** is what [`Aggregator`] counts, in memory and within its limits: addresses of sending hosts,
//! domains, selectors and results. No mail address, subject or content is, and nothing is written to disk. A server
//! that is stopped sends what it has counted; one that dies loses it.
//!
//! **What can be sent** is bounded: a report goes only where the domain's record says, and outside its
//! organization only where the destination agrees in the DNS (section 4); one a domain a period, at most
//! [`MAX_MESSAGES`] recipients a day and [`MAX_PER_DESTINATION`] of one destination domain; nothing is queued while
//! the queue is half full. Mail that is itself a report and passes DMARC is not counted, so two reporting hosts do
//! not go on reporting each other's reports.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use smtpkit::dkim::SignatureResult;
use smtpkit::dmarc::{DmarcResult, Evaluation, Policy as Published, SpfResult};
use smtpkit::dmarc_report::{
    Address, Aggregator, Disposition, Dkim, DkimResult, Metadata, Observation, ObserveError,
    OverrideType, Reason, Report, Spf, destinations,
};
use smtpkit::lookup::Lookup;
use smtpkit::{MailDsn, RcptDsn};

use crate::Account;
use crate::checks::dkim_result;
use crate::directory::{Addresses, Resolution};
use crate::queue::{Envelope, MAX_QUEUED, Queued};
use crate::relay::Relay;
use crate::signing::Signers;
use crate::spool::Joined;
use crate::store::{Delivery, MAX_RECIPIENTS};

/// A reporting period: a UTC day.
const PERIOD: u64 = 86_400;
/// The most recipients of report messages in one day.
pub const MAX_MESSAGES: usize = 1000;
/// The most recipients of one domain that report messages go to in one day.
pub const MAX_PER_DESTINATION: usize = 50;
/// The most reports waiting for a destination to be checked again, and the most XML they hold together.
const MAX_WAITING: usize = 100;
const MAX_WAITING_OCTETS: usize = 8 << 20;
/// How often, and after how long, a destination that could not be checked is asked about again.
const TRIES: u32 = 3;
const AGAIN: Duration = Duration::from_secs(3600);
/// How long the reports of a stopping server may take to be made.
const LAST_WORDS: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(100);

/// What the checks of one message found, as a report has it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub evaluation: Evaluation,
    pub signatures: Vec<SignatureResult>,
    /// The domain SPF was asked about for the envelope, and the result.
    pub spf: Option<(String, SpfResult)>,
    /// The domain of the reverse path; empty for the null path.
    pub envelope_from: String,
}

struct Collected {
    aggregator: Aggregator,
    /// The first second of the period under way.
    begin: u64,
    /// That there was no room has been said this period.
    full: bool,
}

/// A report whose destinations could not all be checked.
struct Waiting {
    report: Report,
    domain: String,
    rua: Vec<String>,
    tries: u32,
    due: Instant,
}

/// What one day has sent already.
#[derive(Default)]
pub(crate) struct Sent {
    messages: usize,
    to: HashMap<String, usize>,
}

impl Sent {
    /// Whether one more may go to `domain`, which is then counted.
    pub(crate) fn allow(&mut self, domain: &str) -> bool {
        if self.messages >= MAX_MESSAGES {
            return false;
        }
        // A name is one destination however it is written.
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let to = self.to.entry(domain).or_default();
        if *to >= MAX_PER_DESTINATION {
            return false;
        }
        *to += 1;
        self.messages += 1;
        true
    }
}

/// How the name of a queue entry that holds a DMARC report begins. Its destinations are those a stranger published.
pub(crate) const QUEUE_PREFIX: &str = "dmarc-";

/// Where a finished report goes, and as whom.
pub(crate) struct Outbox<'a> {
    pub hostname: &'a str,
    pub addresses: Addresses<'a>,
    pub signers: &'a Signers,
    pub relay: &'a Relay,
    pub delivery: &'a dyn Delivery,
}

/// Collects for the reports and sends them.
pub(crate) struct Reporting {
    from: Account,
    collected: Mutex<Collected>,
    /// Asks for what has been counted to be sent before the day is over.
    now: AtomicBool,
    /// No more will be counted: send what there is and end.
    last: AtomicBool,
    sequence: AtomicU64,
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Whether the header section of `head` says the message is a report about a domain (RFC 9990 section 3.5.2; RFC
/// 8460 section 5.3 writes its subject the same way).
fn is_report(head: &[u8]) -> bool {
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .take_while(|l| !l.is_empty());
    let Some(first) = lines.find_map(|l| {
        let (name, value) = l.split_at_checked(8)?;
        name.eq_ignore_ascii_case(b"subject:").then_some(value)
    }) else {
        return false;
    };
    // The subject may be folded anywhere there is white space.
    let folded = lines.take_while(|l| matches!(l.first(), Some(b' ' | b'\t')));
    let mut words = std::iter::once(first)
        .chain(folded.take(4))
        .flat_map(|l| l.split(u8::is_ascii_whitespace))
        .filter(|w| !w.is_empty());
    words.next() == Some(b"Report") && words.next() == Some(b"Domain:")
}

/// What was done with a message, and why where that is not what its domain publishes (RFC 9990 section 3.1.1.9).
fn disposition(evaluation: &Evaluation, refused: bool) -> (Disposition, Vec<Reason>) {
    let Some(applied) = &evaluation.policy else {
        return (Disposition::None, Vec::new());
    };
    let aligned = evaluation.spf_aligned || !evaluation.dkim_aligned.is_empty();
    let done = if refused {
        Disposition::Reject
    } else if aligned && applied.published != Published::None {
        Disposition::Pass
    } else {
        Disposition::None
    };
    let published = match applied.published {
        Published::None => Disposition::None,
        Published::Quarantine => Disposition::Quarantine,
        Published::Reject => Disposition::Reject,
    };
    if aligned || done == published {
        return (done, Vec::new());
    }
    let (kind, comment) = if evaluation.result != DmarcResult::Fail {
        (
            OverrideType::Other,
            Some("authentication could not be completed"),
        )
    } else if applied.requested != applied.published {
        (OverrideType::PolicyTestMode, None)
    } else {
        (OverrideType::LocalPolicy, Some("recorded, not enforced"))
    };
    let reason = Reason {
        kind,
        comment: comment.map(str::to_owned),
    };
    (done, vec![reason])
}

fn result_of(signature: &SignatureResult) -> DkimResult {
    match dkim_result(signature) {
        "pass" => DkimResult::Pass,
        "fail" => DkimResult::Fail,
        "policy" => DkimResult::Policy,
        "temperror" => DkimResult::TempError,
        "permerror" => DkimResult::PermError,
        _ => DkimResult::Neutral,
    }
}

impl Reporting {
    /// Reports from `from`, the first period starting at `started`.
    pub(crate) fn new(from: Account, started: SystemTime) -> Self {
        Self {
            from,
            collected: Mutex::new(Collected {
                aggregator: Aggregator::new(),
                begin: seconds(started),
                full: false,
            }),
            now: AtomicBool::new(false),
            last: AtomicBool::new(false),
            sequence: AtomicU64::new(0),
        }
    }

    fn collected(&self) -> MutexGuard<'_, Collected> {
        // Counts are whole after a panic elsewhere, so counting goes on.
        self.collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Count one message that arrived from `peer`. `head` is its header section, `refused` whether DMARC had it
    /// refused.
    pub(crate) fn count(&self, seen: &Seen, peer: IpAddr, head: &[u8], refused: bool) {
        let evaluation = &seen.evaluation;
        if evaluation.result == DmarcResult::Pass && is_report(head) {
            return;
        }
        let (disposition, reasons) = disposition(evaluation, refused);
        let signatures: Vec<Dkim<'_>> = seen
            .signatures
            .iter()
            .filter_map(|s| {
                Some(Dkim {
                    domain: s.domain.as_deref()?,
                    selector: s.selector.as_deref()?,
                    result: result_of(s),
                })
            })
            .collect();
        let observation = Observation {
            evaluation,
            source_ip: peer.to_canonical(),
            envelope_from: Some(&seen.envelope_from),
            // Who it was for is left out (section 7.2).
            envelope_to: None,
            disposition,
            reasons: &reasons,
            dkim: &signatures,
            spf: seen.spf.as_ref().map(|(domain, result)| Spf {
                domain,
                result: *result,
            }),
        };
        let mut collected = self.collected();
        if collected.aggregator.observe(&observation) == Err(ObserveError::Full) && !collected.full
        {
            collected.full = true;
            eprintln!("no room for more in the DMARC report of this period");
        }
    }

    /// Send what has been counted without waiting for the end of the day.
    pub(crate) fn send_now(&self) {
        self.now.store(true, Ordering::SeqCst);
    }

    /// Say that no more will be counted.
    pub(crate) fn finish(&self) {
        self.last.store(true, Ordering::SeqCst);
    }

    /// The period that is over at `now`, or the one under way when `early`, taken out with its first and last
    /// seconds. A new one is started.
    fn take(&self, now: u64, early: bool) -> Option<(Aggregator, u64, u64)> {
        let mut collected = self.collected();
        let begin = collected.begin;
        let day_ends = (begin / PERIOD + 1) * PERIOD;
        let next = if now >= day_ends {
            day_ends
        } else if early {
            now.max(begin + 1)
        } else {
            return None;
        };
        let taken = std::mem::take(&mut collected.aggregator);
        collected.full = false;
        // Days in which nothing was counted are passed over.
        collected.begin = if now >= day_ends {
            next.max(now / PERIOD * PERIOD)
        } else {
            next
        };
        Some((taken, begin, next - 1))
    }

    /// The thread that sends the reports: until [`finish`](Self::finish), and then once more. `lookup` makes the
    /// DNS that the destinations of one report are checked with.
    pub(crate) fn run<L: Lookup>(&self, outbox: &Outbox<'_>, lookup: impl Fn() -> L) {
        let mut waiting: Vec<Waiting> = Vec::new();
        let mut sent = Sent::default();
        let mut day = seconds(SystemTime::now()) / PERIOD;
        loop {
            let last = self.last.load(Ordering::SeqCst);
            let early = self.now.swap(false, Ordering::SeqCst) || last;
            let now = seconds(SystemTime::now());
            if now / PERIOD != day {
                day = now / PERIOD;
                sent = Sent::default();
            }
            let until = last.then(|| Instant::now() + LAST_WORDS);
            if let Some((aggregator, begin, end)) = self.take(now, early) {
                for domain in aggregator.domains() {
                    // A stop that comes while the reports of a day are being made bounds them too.
                    let stopping = self.last.load(Ordering::SeqCst);
                    let until = until.or_else(|| stopping.then(|| Instant::now() + LAST_WORDS));
                    if until.is_some_and(|u| Instant::now() >= u) {
                        eprintln!("stopping: not every DMARC report was made");
                        break;
                    }
                    let Some(report) = self.report(outbox, &aggregator, domain, begin, end) else {
                        continue;
                    };
                    let one = Waiting {
                        report,
                        domain: domain.to_owned(),
                        rua: aggregator.rua(domain).to_vec(),
                        tries: 0,
                        due: Instant::now(),
                    };
                    self.dispatch(outbox, &mut lookup(), one, &mut sent, &mut waiting);
                }
            }
            if last {
                return;
            }
            let at = Instant::now();
            while let Some(next) = waiting.iter().position(|w| w.due <= at) {
                let one = waiting.swap_remove(next);
                self.dispatch(outbox, &mut lookup(), one, &mut sent, &mut waiting);
            }
            thread::sleep(TICK);
        }
    }

    fn report(
        &self,
        outbox: &Outbox<'_>,
        aggregator: &Aggregator,
        domain: &str,
        begin: u64,
        end: u64,
    ) -> Option<Report> {
        let email = Address::new(&self.from.to_string())?;
        let report_id = self.name(end, outbox.hostname);
        let metadata = Metadata {
            organization: outbox.hostname,
            email: &email,
            extra_contact_info: None,
            receiver: outbox.hostname,
            report_id: &report_id,
            begin,
            end,
            error: None,
            generator: Some(concat!("smtpkit-server ", env!("CARGO_PKG_VERSION"))),
        };
        aggregator
            .report(domain, &metadata)
            .map_err(|e| eprintln!("no DMARC report for {domain}: {e}"))
            .ok()
    }

    /// A name no other report or message of this server has: `dot-atom@dot-atom` of at most 200 characters.
    fn name(&self, time: u64, hostname: &str) -> String {
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        let left = format!("dmarc.{time:x}.{:x}.{n:x}", std::process::id());
        let name = format!("{left}@{hostname}");
        if name.len() > 200 {
            format!("{left}@localhost")
        } else {
            name
        }
    }

    /// Check where a report may go and send it there. What cannot be checked yet is kept to be asked about again.
    fn dispatch<L: Lookup>(
        &self,
        outbox: &Outbox<'_>,
        lookup: &mut L,
        mut one: Waiting,
        sent: &mut Sent,
        waiting: &mut Vec<Waiting>,
    ) {
        let found = destinations(lookup, &one.domain, &one.rua);
        let to: Vec<Address> = found
            .to
            .into_iter()
            .filter(|a| sent.allow(a.domain()))
            .collect();
        if !to.is_empty() {
            self.send(outbox, &one.report, &to);
        }
        one.tries += 1;
        if found.deferred.is_empty() {
            return;
        }
        let held: usize = waiting.iter().map(|w| w.report.xml().len()).sum();
        if one.tries >= TRIES
            || waiting.len() >= MAX_WAITING
            || held + one.report.xml().len() > MAX_WAITING_OCTETS
        {
            eprintln!(
                "DMARC report about {}: {} destination(s) could not be checked and are given up",
                one.domain,
                found.deferred.len()
            );
            return;
        }
        one.rua = found.deferred;
        one.due = Instant::now() + AGAIN;
        waiting.push(one);
    }

    /// Compose, sign and hand over one report: to the mailboxes here, and for elsewhere to the queue.
    fn send(&self, outbox: &Outbox<'_>, report: &Report, to: &[Address]) {
        let now = SystemTime::now();
        let Some(from) = Address::new(&self.from.to_string()) else {
            return;
        };
        let message_id = self.name(seconds(now), outbox.hostname);
        let mut random = [0u8; 16];
        if tlskit_io::random::boxed().fill(&mut random).is_err() {
            eprintln!("DMARC report not sent: no random octets");
            return;
        }
        let mut boundary = String::from("report-");
        for byte in random {
            // Writing to a String cannot fail.
            let _ = write!(boundary, "{byte:02x}");
        }
        let message = match report.message(&from, to, seconds(now), &message_id, &boundary) {
            Ok(message) => message,
            Err(e) => {
                eprintln!("DMARC report not composed: {e}");
                return;
            }
        };
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        let id = format!(
            "{QUEUE_PREFIX}{:x}-{:x}-{n:x}",
            seconds(now),
            std::process::id()
        );
        let to: Vec<&Address> = to.iter().collect();
        if let Err(e) = send_report(outbox, &self.from, &message, &to, &id, &[], now) {
            eprintln!("DMARC report {message_id} not sent: {e}");
        }
    }
}

/// Sign the report `message` from `from` and hand it over: to the mailboxes here, and for elsewhere to the queue, as
/// the entry `id`. `oversigned` names fields the signature has to cover beyond the usual ones.
pub(crate) fn send_report(
    outbox: &Outbox<'_>,
    from: &Account,
    message: &[u8],
    to: &[&Address],
    id: &str,
    oversigned: &[&str],
    now: SystemTime,
) -> Result<(), String> {
    // RFC 3834: nothing is to answer it.
    let message = [&b"Auto-Submitted: auto-generated\r\n"[..], message].concat();
    let whole = Joined {
        before: &[&message],
        file: None,
        after: &[],
    };
    let own = |local: &str, domain: &str| {
        local.eq_ignore_ascii_case(from.local()) && domain == from.domain()
    };
    // A report has to pass DMARC (RFC 9990 section 3.5.2) or be signed (RFC 8460 section 3): never unsigned.
    let Ok(Some(Ok(signature))) = outbox.signers.sign(&whole, now, own, oversigned) else {
        return Err("it could not be signed".into());
    };
    let (here, elsewhere): (Vec<&Address>, Vec<&Address>) = to
        .iter()
        .partition(|a| outbox.addresses.policy.serves(a.domain()));
    let mut mailboxes: Vec<Account> = Vec::new();
    for address in here {
        let Some((local, domain)) = address.as_str().split_once('@') else {
            continue;
        };
        let found = match outbox.addresses.resolve(local, domain) {
            Resolution::Deliver(found) => found,
            // A report is made once: the postmaster has it rather than nobody.
            Resolution::TryLater => {
                eprintln!(
                    "report {id}: an address here cannot be looked up, so the postmaster gets it"
                );
                vec![outbox.addresses.policy.postmaster().clone()]
            }
            Resolution::Unknown => continue,
        };
        for account in found {
            if !mailboxes.contains(&account) {
                mailboxes.push(account);
            }
        }
    }
    let return_path = format!("Return-Path: <{from}>\r\n");
    let parts: [&[u8]; 3] = [return_path.as_bytes(), signature.as_bytes(), &message];
    for some in mailboxes.chunks(MAX_RECIPIENTS) {
        let notice = Joined {
            before: &parts,
            file: None,
            after: &[],
        };
        if let Err(e) = outbox.delivery.deliver_notice_from(some, &notice, now) {
            eprintln!("report {id} not delivered here: {e}");
        }
    }
    if !elsewhere.is_empty() {
        let parts = [signature.as_bytes(), &message];
        queue(outbox.relay, from, id, &parts, &elsewhere, now).map_err(|e| e.to_string())?;
    }
    eprintln!(
        "report {id}: {} mailbox(es) here, {} recipient(s) elsewhere",
        mailboxes.len(),
        elsewhere.len()
    );
    Ok(())
}

fn queue(
    relay: &Relay,
    from: &Account,
    id: &str,
    parts: &[&[u8]],
    to: &[&Address],
    now: SystemTime,
) -> std::io::Result<()> {
    // Reports never take the room that users' mail needs.
    if relay.queue().ids()?.len() >= MAX_QUEUED / 2 {
        return Err(std::io::Error::other("the queue is half full"));
    }
    let envelope = Envelope {
        from: Some(from.to_string()),
        owner: from.to_string(),
        queued: now,
        attempts: 0,
        next: now,
        dsn: MailDsn::default(),
        recipients: to
            .iter()
            .map(|a| Queued {
                address: a.as_str().to_owned(),
                dsn: RcptDsn::default(),
            })
            .collect(),
        // Nobody waits to hear that a report is waiting.
        delayed: true,
        requiretls: false,
    };
    relay.queue().stage(id, parts)?.commit(&envelope)?;
    relay.wake();
    Ok(())
}

#[cfg(test)]
mod tests {
    use smtpkit::dmarc::{Author, Identifiers, evaluate};
    use smtpkit::lookup::MemoryLookup;

    use super::*;

    fn seen(record: &str, passed: &[&str]) -> Seen {
        let mut dns = MemoryLookup::default();
        dns.add_txt("_dmarc.a.test", record);
        let evaluation = evaluate(
            &mut dns,
            Author::Header(b"From: x@a.test\r\n\r\n"),
            &Identifiers {
                spf: None,
                dkim_pass: passed,
                dkim_temperror: &[],
            },
        );
        Seen {
            evaluation,
            signatures: Vec::new(),
            spf: None,
            envelope_from: "a.test".into(),
        }
    }

    const RECORD: &str = "v=DMARC1; p=reject; rua=mailto:r@a.test";

    #[test]
    fn what_was_done_is_said_with_a_reason_where_it_differs() {
        let of = |record: &str, passed: &[&str], refused| {
            let (done, why) = disposition(&seen(record, passed).evaluation, refused);
            (done, why.first().map(|r| r.kind))
        };
        assert_eq!(of(RECORD, &["a.test"], false), (Disposition::Pass, None));
        assert_eq!(of(RECORD, &[], true), (Disposition::Reject, None));
        assert_eq!(
            of(RECORD, &[], false),
            (Disposition::None, Some(OverrideType::LocalPolicy))
        );
        assert_eq!(
            of("v=DMARC1; p=quarantine; t=y", &[], false),
            (Disposition::None, Some(OverrideType::PolicyTestMode))
        );
        assert_eq!(
            of("v=DMARC1; p=none", &[], false),
            (Disposition::None, None)
        );
        assert_eq!(
            of("v=DMARC1; p=none", &["a.test"], false),
            (Disposition::None, None)
        );
    }

    #[test]
    fn a_report_that_passes_is_not_counted() {
        let reporting = Reporting::new(Account::new("dmarc", "example.org").unwrap(), UNIX_EPOCH);
        let peer = "192.0.2.1".parse().unwrap();
        let head = b"Subject:\r\n Report Domain: example.org\r\n Submitter: a.test\r\n\r\n";
        assert!(is_report(head));
        for other in [
            &b"Subject: report domain: x\r\n\r\n"[..],
            b"Subject: Re: Report Domain: x\r\n\r\n",
            b"To: a\r\n\r\nSubject: Report Domain: x\r\n",
            b"Subject",
            b"",
        ] {
            assert!(!is_report(other), "{other:?}");
        }
        let counted = |seen: &Seen, head: &[u8]| {
            reporting.count(seen, peer, head, false);
            let (taken, _, _) = reporting.take(PERIOD, true).unwrap();
            taken.domains().count()
        };
        assert_eq!(counted(&seen(RECORD, &["a.test"]), head), 0);
        // The subject alone does not keep forged mail out of the report.
        assert_eq!(counted(&seen(RECORD, &[]), head), 1);
        assert_eq!(counted(&seen(RECORD, &["a.test"]), b"\r\n"), 1);
        // A domain that asks for no report is not remembered.
        assert_eq!(counted(&seen("v=DMARC1; p=reject", &[]), b"\r\n"), 0);
    }

    #[test]
    fn a_period_is_a_day_and_the_next_starts_where_it_ends() {
        let start = UNIX_EPOCH + Duration::from_secs(10 * PERIOD + 100);
        let reporting = Reporting::new(Account::new("d", "example.org").unwrap(), start);
        let ends = |now, early| reporting.take(now, early).map(|(_, b, e)| (b, e));
        assert_eq!(ends(10 * PERIOD + 200, false), None);
        assert_eq!(
            ends(10 * PERIOD + 200, true),
            Some((10 * PERIOD + 100, 10 * PERIOD + 199))
        );
        assert_eq!(
            ends(11 * PERIOD + 3, false),
            Some((10 * PERIOD + 200, 11 * PERIOD - 1))
        );
        assert_eq!(ends(11 * PERIOD + 4, false), None);
        // Days with nothing are passed over, not reported one by one.
        assert_eq!(
            ends(15 * PERIOD + 9, false),
            Some((11 * PERIOD, 12 * PERIOD - 1))
        );
        assert_eq!(ends(15 * PERIOD + 9, false), None);
        // Twice within a second still gives periods that do not overlap.
        let (first, second) = (ends(15 * PERIOD + 9, true), ends(15 * PERIOD + 9, true));
        assert_eq!(first, Some((15 * PERIOD, 15 * PERIOD + 8)));
        assert_eq!(second, Some((15 * PERIOD + 9, 15 * PERIOD + 9)));
    }

    #[test]
    fn what_one_day_sends_is_bounded() {
        let mut sent = Sent::default();
        let to = |domain: usize| Address::new(&format!("r@d{domain}.test")).unwrap();
        for _ in 0..MAX_PER_DESTINATION {
            assert!(sent.allow(to(0).domain()));
        }
        assert!(!sent.allow(to(0).domain()));
        let more = (1..=MAX_MESSAGES)
            .filter(|&i| sent.allow(to(i).domain()))
            .count();
        assert_eq!(more, MAX_MESSAGES - MAX_PER_DESTINATION);
    }
}
