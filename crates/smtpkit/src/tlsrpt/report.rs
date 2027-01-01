//! Counting sessions, writing the report (§4) and the message that carries it (§5).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use crate::report::{
    Address, Attachment, ComposeError, ReportMail, gzip, is_dot_atom, is_host_name, rfc3339,
};

use crate::tlsrpt::json;

/// The most applied policies told apart in one report.
pub const MAX_POLICIES: usize = 16;
/// The most distinct failure details of one policy.
pub const MAX_DETAILS: usize = 100;
const MAX_TEXT: usize = 255;
const MAX_URI: usize = 2048;
const MAX_LINES: usize = 600;
const MAX_LINE: usize = 1024;
const MAX_POLICY_TEXT: usize = 64 * 1024;
const MAX_MX: usize = 512;

/// The media type of an uncompressed report.
pub const MEDIA_TYPE_JSON: &str = "application/tlsrpt+json";
/// The media type of a compressed report.
pub const MEDIA_TYPE_GZIP: &str = "application/tlsrpt+gzip";
/// The header fields of a report message that its DKIM signature should cover (§5.3).
pub const SIGNED_FIELDS: [&str; 9] = [
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "TLS-Report-Domain",
    "TLS-Report-Submitter",
    "MIME-Version",
    "Content-Type",
];

/// What kind of policy was applied (§4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyType {
    /// DANE TLSA records.
    Tlsa,
    /// An MTA-STS policy.
    Sts,
    /// Neither was found.
    NoPolicyFound,
}

impl PolicyType {
    /// The word in the report.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tlsa => "tlsa",
            Self::Sts => "sts",
            Self::NoPolicyFound => "no-policy-found",
        }
    }
}

/// How a session failed (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResultType {
    /// The host does not support `STARTTLS`.
    StartTlsNotSupported,
    /// The certificate does not name the host as the policy requires.
    CertificateHostMismatch,
    /// The certificate has expired.
    CertificateExpired,
    /// The certificate is not trusted for another reason.
    CertificateNotTrusted,
    /// Any other failure; say which in the reason code.
    ValidationFailure,
    /// No TLSA record of the set is usable.
    TlsaInvalid,
    /// The resolver gave no record that validates.
    DnssecInvalid,
    /// DANE is required and the host has no validated TLSA record.
    DaneRequired,
    /// The MTA-STS policy could not be fetched.
    StsPolicyFetchError,
    /// The MTA-STS policy is not valid.
    StsPolicyInvalid,
    /// The policy host's certificate did not verify.
    StsWebpkiInvalid,
}

impl ResultType {
    /// The word in the report.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StartTlsNotSupported => "starttls-not-supported",
            Self::CertificateHostMismatch => "certificate-host-mismatch",
            Self::CertificateExpired => "certificate-expired",
            Self::CertificateNotTrusted => "certificate-not-trusted",
            Self::ValidationFailure => "validation-failure",
            Self::TlsaInvalid => "tlsa-invalid",
            Self::DnssecInvalid => "dnssec-invalid",
            Self::DaneRequired => "dane-required",
            Self::StsPolicyFetchError => "sts-policy-fetch-error",
            Self::StsPolicyInvalid => "sts-policy-invalid",
            Self::StsWebpkiInvalid => "sts-webpki-invalid",
        }
    }
}

/// The policy a session was held under.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Policy {
    /// Its kind.
    pub kind: PolicyType,
    /// The policy itself: the lines of an MTA-STS policy, or one TLSA record a string (§4.5).
    pub strings: Vec<String>,
    /// The `mx` patterns of an MTA-STS policy.
    pub mx_host: Vec<String>,
}

/// One way a session failed. What is not known stays `None` and is left out of the report.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FailureDetail {
    /// The kind of failure.
    pub result: ResultType,
    /// The address this host sent from.
    pub sending_mta_ip: Option<IpAddr>,
    /// The MX name connected to.
    pub receiving_mx_hostname: Option<String>,
    /// What the host called itself in its greeting or reply to `EHLO`.
    pub receiving_mx_helo: Option<String>,
    /// The address connected to.
    pub receiving_ip: Option<IpAddr>,
    /// A URI with more about it.
    pub additional_information: Option<String>,
    /// A short code or text from the TLS library.
    pub failure_reason_code: Option<String>,
}

impl FailureDetail {
    /// A failure of this kind with nothing else known.
    #[must_use]
    pub fn new(result: ResultType) -> Self {
        Self {
            result,
            sending_mta_ip: None,
            receiving_mx_hostname: None,
            receiving_mx_helo: None,
            receiving_ip: None,
            additional_information: None,
            failure_reason_code: None,
        }
    }
}

fn cut(text: &str, most: usize) -> String {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].into()
}

impl Policy {
    fn bounded(&self) -> Self {
        let mut room = MAX_POLICY_TEXT;
        let strings = self
            .strings
            .iter()
            .take(MAX_LINES)
            .map(|line| {
                let line = cut(line, MAX_LINE.min(room));
                room -= line.len();
                line
            })
            .collect();
        Self {
            kind: self.kind,
            strings,
            mx_host: self
                .mx_host
                .iter()
                .take(MAX_MX)
                .map(|m| cut(m, MAX_TEXT))
                .collect(),
        }
    }
}

impl FailureDetail {
    fn bounded(&self) -> Self {
        let cut_to = |text: &Option<String>, most| text.as_deref().map(|t| cut(t, most));
        Self {
            receiving_mx_hostname: cut_to(&self.receiving_mx_hostname, MAX_TEXT),
            receiving_mx_helo: cut_to(&self.receiving_mx_helo, MAX_TEXT),
            additional_information: cut_to(&self.additional_information, MAX_URI),
            failure_reason_code: cut_to(&self.failure_reason_code, MAX_TEXT),
            ..*self
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Counts {
    success: u64,
    failure: u64,
    details: BTreeMap<FailureDetail, u64>,
}

/// Why there is no report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// No session was counted.
    Empty,
    /// The range ends before it starts, or past the year 9999.
    Date,
    /// The report identifier is not `dot-atom` or `dot-atom@dot-atom` of at most 200 characters.
    ReportId,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no session to report",
            Self::Date => "invalid report date range",
            Self::ReportId => "invalid report identifier",
        })
    }
}

impl core::error::Error for ReportError {}

/// Who reports, and about when.
#[derive(Clone, Copy, Debug)]
pub struct Metadata<'a> {
    /// The reporting organization.
    pub organization: &'a str,
    /// Whom to ask about the report; its domain is the submitter's.
    pub contact: &'a Address,
    /// Unique among this submitter's reports, `dot-atom` or `dot-atom@dot-atom`.
    pub report_id: &'a str,
    /// The first second covered, since 1970 UTC.
    pub start: u64,
    /// The last second covered; a report is usually one UTC day (§4.1).
    pub end: u64,
}

/// The sessions with one Policy Domain over one period.
#[derive(Clone, Debug)]
pub struct Collector {
    domain: String,
    policies: BTreeMap<Policy, Counts>,
    dropped: u64,
}

impl Collector {
    /// Start counting for a Policy Domain in A-labels, or `None` if it is not one.
    #[must_use]
    pub fn new(policy_domain: &str) -> Option<Self> {
        is_host_name(policy_domain).then(|| Self {
            domain: policy_domain.to_ascii_lowercase(),
            policies: BTreeMap::new(),
            dropped: 0,
        })
    }

    /// Count one session: a success if nothing failed, otherwise a failure with each of its causes. A session under
    /// a policy beyond [`MAX_POLICIES`] is only counted in [`Self::dropped`]; a detail beyond [`MAX_DETAILS`] leaves
    /// the session in the failure total without it. Long text is cut.
    pub fn session(&mut self, policy: &Policy, failures: &[FailureDetail]) {
        let policy = policy.bounded();
        if self.policies.len() >= MAX_POLICIES && !self.policies.contains_key(&policy) {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let counts = self.policies.entry(policy).or_default();
        if failures.is_empty() {
            counts.success = counts.success.saturating_add(1);
            return;
        }
        counts.failure = counts.failure.saturating_add(1);
        for failure in failures.iter().take(MAX_DETAILS) {
            let failure = failure.bounded();
            if counts.details.len() < MAX_DETAILS || counts.details.contains_key(&failure) {
                let count = counts.details.entry(failure).or_default();
                *count = count.saturating_add(1);
            }
        }
    }

    /// Sessions under a policy there was no room for.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The report of what was counted.
    ///
    /// # Errors
    ///
    /// See [`ReportError`].
    pub fn report(&self, metadata: &Metadata<'_>) -> Result<Report, ReportError> {
        if self.policies.is_empty() {
            return Err(ReportError::Empty);
        }
        let id = metadata.report_id;
        let (left, right) = id.split_once('@').map_or((id, None), |(l, r)| (l, Some(r)));
        if id.len() > 200 || !is_dot_atom(left) || !right.is_none_or(is_dot_atom) {
            return Err(ReportError::ReportId);
        }
        if metadata.end < metadata.start {
            return Err(ReportError::Date);
        }
        let start = rfc3339(metadata.start).ok_or(ReportError::Date)?;
        let end = rfc3339(metadata.end).ok_or(ReportError::Date)?;

        let mut out = String::from("{");
        let organization = cut(metadata.organization, MAX_TEXT);
        json::member(&mut out, "organization-name", &organization);
        out.push_str(",\"date-range\":{");
        json::member(&mut out, "start-datetime", &start);
        out.push(',');
        json::member(&mut out, "end-datetime", &end);
        out.push_str("},");
        json::member(&mut out, "contact-info", metadata.contact.as_str());
        out.push(',');
        json::member(&mut out, "report-id", id);
        out.push_str(",\"policies\":[");
        for (i, (policy, counts)) in self.policies.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            self.write_policy(&mut out, policy, counts);
        }
        out.push_str("]}");
        Ok(Report {
            domain: self.domain.clone(),
            submitter: metadata.contact.domain().to_ascii_lowercase(),
            id: id.into(),
            start: metadata.start,
            end: metadata.end,
            json: out,
        })
    }

    fn write_policy(&self, out: &mut String, policy: &Policy, counts: &Counts) {
        out.push_str("{\"policy\":{");
        json::member(out, "policy-type", policy.kind.as_str());
        if !policy.strings.is_empty() {
            out.push_str(",\"policy-string\":");
            json::strings(out, &policy.strings);
        }
        out.push(',');
        json::member(out, "policy-domain", &self.domain);
        if !policy.mx_host.is_empty() {
            // An array, as §4.4 defines it and held erratum 6241 would have the appendix show it.
            out.push_str(",\"mx-host\":");
            json::strings(out, &policy.mx_host);
        }
        out.push_str("},\"summary\":{");
        json::number(out, "total-successful-session-count", counts.success);
        out.push(',');
        json::number(out, "total-failure-session-count", counts.failure);
        out.push('}');
        if !counts.details.is_empty() {
            out.push_str(",\"failure-details\":[");
            for (i, (detail, count)) in counts.details.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_detail(out, detail, *count);
            }
            out.push(']');
        }
        out.push('}');
    }
}

fn write_detail(out: &mut String, detail: &FailureDetail, count: u64) {
    out.push('{');
    json::member(out, "result-type", detail.result.as_str());
    let address = |a: Option<IpAddr>| a.map(|a| format!("{a}"));
    let sending = address(detail.sending_mta_ip);
    let receiving = address(detail.receiving_ip);
    for (name, value) in [
        ("sending-mta-ip", &sending),
        ("receiving-mx-hostname", &detail.receiving_mx_hostname),
        ("receiving-mx-helo", &detail.receiving_mx_helo),
        ("receiving-ip", &receiving),
        ("additional-information", &detail.additional_information),
        ("failure-reason-code", &detail.failure_reason_code),
    ] {
        if let Some(value) = value {
            out.push(',');
            json::member(out, name, value);
        }
    }
    out.push(',');
    json::number(out, "failed-session-count", count);
    out.push('}');
}

/// A report, ready to be sent.
#[derive(Clone, Debug)]
pub struct Report {
    domain: String,
    submitter: String,
    id: String,
    start: u64,
    end: u64,
    json: String,
}

impl Report {
    /// The JSON.
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }

    /// The JSON compressed, which is what to `POST` with [`MEDIA_TYPE_GZIP`] (§5.2, §5.4).
    #[must_use]
    pub fn compressed(&self) -> Vec<u8> {
        gzip(self.json.as_bytes())
    }

    /// The recommended name of the compressed report (§5.1); `unique` is letters and digits that tell apart reports
    /// of one domain and period. `None` if it is anything else.
    #[must_use]
    pub fn file_name(&self, unique: Option<&str>) -> Option<String> {
        let mut name = format!(
            "{}!{}!{}!{}",
            self.submitter, self.domain, self.start, self.end
        );
        if let Some(unique) = unique {
            if unique.is_empty() || !unique.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            name.push('!');
            name.push_str(unique);
        }
        name.push_str(".json.gz");
        Some(name)
    }

    /// The message of §5.3: `multipart/report` with the compressed report, `TLS-Report-Domain` and
    /// `TLS-Report-Submitter`. It is not signed; see [`SIGNED_FIELDS`].
    ///
    /// # Errors
    ///
    /// See [`ComposeError`].
    pub fn message(
        &self,
        from: &Address,
        to: &Address,
        date: u64,
        message_id: &str,
        boundary: &str,
    ) -> Result<Vec<u8>, ComposeError> {
        let id = if self.id.contains('@') {
            self.id.clone()
        } else {
            format!("{}@{}", self.id, self.submitter)
        };
        let subject = format!(
            "Report Domain: {} Submitter: {} Report-ID: <{id}>",
            self.domain, self.submitter
        );
        let explanation = format!(
            "This is an aggregate TLS report from {} about {}.\r\n",
            self.submitter, self.domain
        );
        let content = self.compressed();
        let file_name = self.file_name(None).ok_or(ComposeError::FileName)?;
        ReportMail {
            from,
            to: core::slice::from_ref(to),
            date,
            message_id,
            subject: &subject,
            fields: &[
                ("TLS-Report-Domain", &self.domain),
                ("TLS-Report-Submitter", &self.submitter),
            ],
            report_type: Some("tlsrpt"),
            explanation: &explanation,
            attachment: Attachment {
                media_type: MEDIA_TYPE_GZIP,
                file_name: &file_name,
                content: &content,
            },
            boundary,
        }
        .compose()
    }
}
