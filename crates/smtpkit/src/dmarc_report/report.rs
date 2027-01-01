//! The XML of Appendix A and the message of §3.5.2.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::dmarc::{Alignment, Policy, Record};
use crate::report::{
    Address, Attachment, ComposeError, ReportMail, gzip, is_dot_atom, is_host_name,
};

use crate::dmarc_report::aggregate::{Aggregator, Row};
use crate::dmarc_report::xml::{close, element, open};

const MAX_TEXT: usize = 255;
const NAMESPACE: &str = "urn:ietf:params:xml:ns:dmarc-2.0";

/// Why there is no report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// Nothing was counted for the domain.
    Empty,
    /// The period ends before it begins.
    Date,
    /// The report identifier is not `dot-atom` or `dot-atom@dot-atom` of at most 200 characters.
    ReportId,
    /// The receiver is not a host name.
    Receiver,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "nothing to report for the domain",
            Self::Date => "invalid report date range",
            Self::ReportId => "invalid report identifier",
            Self::Receiver => "invalid reporting domain",
        })
    }
}

impl core::error::Error for ReportError {}

/// Who reports, and about when.
#[derive(Clone, Copy, Debug)]
pub struct Metadata<'a> {
    /// The reporting organization.
    pub organization: &'a str,
    /// Whom to ask about reports.
    pub email: &'a Address,
    /// Further contact details.
    pub extra_contact_info: Option<&'a str>,
    /// The domain name of the Mail Receiver, used in the file name and subject.
    pub receiver: &'a str,
    /// Unique among reports to the same domain (§3.5.1): `dot-atom` or `dot-atom@dot-atom`.
    pub report_id: &'a str,
    /// The first second of the period, since 1970 UTC.
    pub begin: u64,
    /// The last second of the period.
    pub end: u64,
    /// What went wrong reading the domain's record (§3.1.5).
    pub error: Option<&'a str>,
    /// The name and version of the software.
    pub generator: Option<&'a str>,
}

fn text(out: &mut String, name: &str, value: &str) {
    let value: String = value.chars().take(MAX_TEXT).collect();
    element(out, name, &value);
}

fn policy_published(out: &mut String, domain: &str, record: &Record) {
    open(out, "policy_published");
    element(out, "domain", domain);
    // Unspecified tags have their default values (§3.1.1.5).
    let p = record.p.unwrap_or(Policy::None);
    let sp = record.sp.unwrap_or(p);
    element(out, "p", p.as_str());
    element(out, "sp", sp.as_str());
    element(out, "np", record.np.unwrap_or(sp).as_str());
    let mode = |a| match a {
        Alignment::Relaxed => "r",
        Alignment::Strict => "s",
    };
    element(out, "adkim", mode(record.adkim));
    element(out, "aspf", mode(record.aspf));
    element(out, "discovery_method", "treewalk");
    element(out, "testing", if record.testing { "y" } else { "n" });
    close(out, "policy_published");
}

fn record(out: &mut String, row: &Row, count: u64) {
    let verdict = |aligned| if aligned { "pass" } else { "fail" };
    open(out, "record");
    open(out, "row");
    element(out, "source_ip", &row.source_ip.to_string());
    element(out, "count", &count.to_string());
    open(out, "policy_evaluated");
    element(out, "disposition", row.disposition.as_str());
    element(out, "dkim", verdict(row.dkim_aligned));
    element(out, "spf", verdict(row.spf_aligned));
    for reason in &row.reasons {
        open(out, "reason");
        element(out, "type", reason.kind.as_str());
        if let Some(comment) = &reason.comment {
            element(out, "comment", comment);
        }
        close(out, "reason");
    }
    close(out, "policy_evaluated");
    close(out, "row");
    open(out, "identifiers");
    if let Some(from) = &row.envelope_from {
        element(out, "envelope_from", from);
    }
    if let Some(to) = &row.envelope_to {
        element(out, "envelope_to", to);
    }
    element(out, "header_from", &row.header_from);
    close(out, "identifiers");
    open(out, "auth_results");
    for signature in &row.dkim {
        open(out, "dkim");
        element(out, "domain", &signature.domain);
        element(out, "selector", &signature.selector);
        element(out, "result", signature.result.as_str());
        close(out, "dkim");
    }
    if let Some((domain, result)) = &row.spf {
        open(out, "spf");
        element(out, "domain", domain);
        element(out, "scope", "mfrom");
        element(out, "result", result);
        close(out, "spf");
    }
    close(out, "auth_results");
    close(out, "record");
}

impl Aggregator {
    /// The report of one Policy Domain.
    ///
    /// # Errors
    ///
    /// See [`ReportError`].
    pub fn report(
        &self,
        policy_domain: &str,
        metadata: &Metadata<'_>,
    ) -> Result<Report, ReportError> {
        let domain = self.domains.get(policy_domain).ok_or(ReportError::Empty)?;
        let id = metadata.report_id;
        let (left, right) = id.split_once('@').map_or((id, None), |(l, r)| (l, Some(r)));
        if id.len() > 200 || !is_dot_atom(left) || !right.is_none_or(is_dot_atom) {
            return Err(ReportError::ReportId);
        }
        if metadata.end < metadata.begin {
            return Err(ReportError::Date);
        }
        if !is_host_name(metadata.receiver) {
            return Err(ReportError::Receiver);
        }

        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str("<feedback xmlns=\"");
        out.push_str(NAMESPACE);
        out.push_str("\">");
        element(&mut out, "version", "1.0");
        open(&mut out, "report_metadata");
        text(&mut out, "org_name", metadata.organization);
        element(&mut out, "email", metadata.email.as_str());
        if let Some(info) = metadata.extra_contact_info {
            text(&mut out, "extra_contact_info", info);
        }
        element(&mut out, "report_id", id);
        open(&mut out, "date_range");
        element(&mut out, "begin", &metadata.begin.to_string());
        element(&mut out, "end", &metadata.end.to_string());
        close(&mut out, "date_range");
        if let Some(error) = metadata.error {
            text(&mut out, "error", error);
        }
        if let Some(generator) = metadata.generator {
            text(&mut out, "generator", generator);
        }
        close(&mut out, "report_metadata");
        policy_published(&mut out, policy_domain, &domain.record);
        for (row, count) in &domain.rows {
            record(&mut out, row, *count);
        }
        close(&mut out, "feedback");
        out.push('\n');
        Ok(Report {
            domain: policy_domain.into(),
            receiver: metadata.receiver.to_ascii_lowercase(),
            id: id.into(),
            begin: metadata.begin,
            end: metadata.end,
            xml: out,
        })
    }
}

/// A report, ready to be sent. To send it again, send the same one: the file name and identifier stay (§3.5.2).
#[derive(Clone, Debug)]
pub struct Report {
    domain: String,
    receiver: String,
    id: String,
    begin: u64,
    end: u64,
    xml: String,
}

impl Report {
    /// The XML.
    #[must_use]
    pub fn xml(&self) -> &str {
        &self.xml
    }

    /// The XML compressed (§3.5.2), sent as `application/gzip`.
    #[must_use]
    pub fn compressed(&self) -> Vec<u8> {
        gzip(self.xml.as_bytes())
    }

    /// The name of the compressed report (§3.5.2); `unique` is letters and digits that tell apart reports of one
    /// domain and period. `None` if it is anything else.
    #[must_use]
    pub fn file_name(&self, unique: Option<&str>) -> Option<String> {
        let mut name = format!(
            "{}!{}!{}!{}",
            self.receiver, self.domain, self.begin, self.end
        );
        if let Some(unique) = unique {
            if unique.is_empty() || !unique.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            name.push('!');
            name.push_str(unique);
        }
        name.push_str(".xml.gz");
        Some(name)
    }

    /// The message of §3.5.2: a text part and the compressed report, with the subject the section gives. It is not
    /// signed, and it has to pass DMARC.
    ///
    /// # Errors
    ///
    /// See [`ComposeError`].
    pub fn message(
        &self,
        from: &Address,
        to: &[Address],
        date: u64,
        message_id: &str,
        boundary: &str,
    ) -> Result<Vec<u8>, ComposeError> {
        let subject = format!(
            "Report Domain: {} Submitter: {} Report-ID: <{}>",
            self.domain, self.receiver, self.id
        );
        let explanation = format!(
            "This is a DMARC aggregate report from {} about {}.\r\n",
            self.receiver, self.domain
        );
        let content = self.compressed();
        let file_name = self.file_name(None).ok_or(ComposeError::FileName)?;
        ReportMail {
            from,
            to,
            date,
            message_id,
            subject: &subject,
            fields: &[],
            report_type: None,
            explanation: &explanation,
            attachment: Attachment {
                media_type: "application/gzip",
                file_name: &file_name,
                content: &content,
            },
            boundary,
        }
        .compose()
    }
}
