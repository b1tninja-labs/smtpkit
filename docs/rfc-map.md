# RFC spine

Read through the `primarysource` RFC tools on 2026-12-12: status and "updated by" from `rfc_info`, errata from
`rfc_errata`, text with `rfc_read` or `rfc_grep`. "Text not read" means the title, status and abstract only.

| RFC | Title | Status | Obsoletes / updated by | Errata checked (which matter) | What we take from it | Milestone |
|---|---|---|---|---|---|---|
| 5321 | Simple Mail Transfer Protocol | Draft Standard, current | obsoletes 2821; updates 1123; updated by 7504 | 3 verified: 1683 (trace ABNF, matters for `Received`), 4198 (the client, not the server, tests the first digit), 2578 (editorial) | read §2.2.2, §2.3.5, §2.3.8, §2.4, §3.1, §3.3, §3.8, §4.1 to §4.3, §4.4, §4.5.1 to §4.5.3, §6.3, §7.8, D.1 | M1, M2, M3 |
| 5322 | Internet Message Format | Draft Standard, current | obsoletes 2822; updated by 6854 | 8 verified, none on the sections read | §3.2.3 `atext`; §3.3 date-time for `Received` | M1, M2 |
| 1035 | Domain names | text not read beyond one line | | not checked | label limit of 63 octets (§2.3.4, by grep) | M1 |
| 1870 | Message Size Declaration | Internet Standard 10, current | obsoletes 1653 | none | §3 to §6: `SIZE`, what counts, 452 and 552 | M1, M3 |
| 6152 | 8-bit MIME Transport | Internet Standard 71, current | obsoletes 1652 | none verified (one rejected) | §2: `BODY=7BIT` and `8BITMIME` | M1, M3 |
| 2920 | Command Pipelining | Internet Standard 60, current | obsoletes 2197 | none | §3: server ordering, client grouping and its window | M1, M3 |
| 2034 | Returning Enhanced Error Codes | Proposed Standard, current | | none | §4, §5: the code on every 2xx, 4xx, 5xx line except greeting and `EHLO`/`HELO` | M1 |
| 3463 | Enhanced Mail System Status Codes | Draft Standard, current | obsoletes 1893; updated by 3886, 4468, 4865, 4954, 5248 | none verified (one held, a typo) | §2, §3: syntax and codes | M1 |
| 5248 | Registry for enhanced status codes | BCP 138, current | updates 3463, 4468, 4954 | none verified (one on file); text not read | the registry; `5.6.7` is taken from RFC 6531 | M1 |
| 3207 | STARTTLS | Proposed Standard, current | obsoletes 2487; updated by 7817 | 1 verified (324, a missing reference) | §4, §6: the handoff, discarding state, last in a pipelined group | M1, M3 |
| 4954 | Authentication | Proposed Standard, current | obsoletes 2554; updated by 5248 | 5 verified: 5224 (the initial response reference is RFC 2222 §5.1), 1, 1021, 1022, 4015 editorial | §3 to §6: the exchange, line lengths, reply codes, `AUTH=` | M1, M2, M3 |
| 4422 | SASL | Proposed Standard, current | obsoletes 2222 | none | §3.1: mechanism names | M1 |
| 6409 | Message Submission | Internet Standard 72, current | obsoletes 4409; updated by 8314 | 1 verified (3995, §8.7, editorial) | §4: authentication by default, 530, 554 | M1, M2 |
| 8314 | Implicit TLS for submission and access | Proposed Standard, current | updated by 8997; updates 6409 and others | none verified (one on file) | §3.3 port 465; §4 server duties and the `tls` trace clause | M1, M2 |
| 8997 | Deprecation of TLS 1.1 for submission | Proposed Standard, current | updates 8314 | none; text not read | TLS version floor | M2 |
| 7817 | TLS server identity for email | Proposed Standard, current | updates 3207 and others | none; §3 read | the smarthost's certificate check | M2 |
| 3848 | ESMTP and LMTP transmission types | Draft Standard, current | | none | §1: `with ESMTPS`, `ESMTPSA` and the rest | M2 |
| 7504 | 521 and 556 reply codes | Proposed Standard, current | updates 1846, 5321 | none | §3: refusing at the greeting | M2 |
| 3461 | Delivery Status Notifications (SMTP) | Draft Standard, current | obsoletes 1891; updated by 3798, 3885, 5337, 6533, 8098 | 5 verified: 686 (xtext is in §4), others editorial | §4 xtext and parameters, §5, §6 | M1, M4 |
| 3464 | Delivery report format | Draft Standard, current | obsoletes 1894; updated by 4865, 5337, 6533 | 2 verified, both editorial; §2 read | the bounce message | M2 |
| 3030 | Chunking and binary MIME | Proposed Standard, current | obsoletes 1830 | 1 verified (349, a digit in an example) | §2, §3: `BDAT` and `BINARYMIME` in both directions | M1, M4 |
| 6531 | Internationalized Email (SMTPUTF8) | Proposed Standard, current | obsoletes 5336 | 1 verified (7580: it extends 5321, does not update it) | §3, §4.3: parameter, syntax, reply codes, trace | M1, M2, M3 |
| 8689 | REQUIRETLS | Proposed Standard, current | | none verified (7705 reported on §4.2.1, 8593 rejected) | §2 to §5: offered inside TLS, carried in the queue, required of the smarthost, reported otherwise | M4 |
| 2033 | LMTP | Informational, current | | none | §4, §5: `LHLO`, a reply per recipient, 503 for `DATA` without one, never port 25 | M1 (codec), M4 |

## Line endings and SMTP smuggling

What the current specification requires, from §2.3.8 and §4.1.1.4 of RFC 5321:

- A conforming implementation MUST NOT recognize or generate any terminator other than CRLF.
- A client MUST NOT send a bare CR or LF.
- A server MUST NOT accept bare LF line endings, and in particular MUST NOT take `<LF>.<LF>` as the end of data.

What this library does beyond that: a bare CR or LF anywhere in a command or after `DATA` ends the connection with 421 (the
text does not say what to reply; inside a `BDAT` chunk, whose end is counted, it refuses the message with 554 unless it
is the body of a `BINARYMIME` one), nothing of an unfinished message is delivered, an unoffered `BDAT` closes the connection, and octets
behind `STARTTLS` are refused. The client refuses content holding a bare CR or LF. No Internet-Draft revising RFC
5321 is stored in `primarysource`; the datatracker was not checked.

## Outside this library

| RFC | Title | Status | Why not here |
|---|---|---|---|
| 8461 | MTA-STS | Proposed Standard; no verified errata, four reported | the record, the policy and the decisions are in `smtpkit::mtasts`; `smtpkit-server` fetches over DNS and HTTPS, checks the certificates and asks `Client` for `TlsPolicy::Required` |
| 7672 | DANE for SMTP | Proposed Standard; 1 verified erratum (5395) | `smtpkit-server` applies it in direct delivery with the `AD` bit of a resolver on loopback; it validates nothing itself |
| 8460 | SMTP TLS Reporting | Proposed Standard; 1 verified erratum (8070) | the record, the report and its message are in `smtpkit::tlsrpt`; `smtpkit-server` counts the sessions of direct delivery, signs and sends |

## Read for DANE (2026-12-13)

RFC 7672 §1.3, §2, §3, §8, Proposed Standard, one verified erratum (5395); RFC 7671 §5 and §9 and RFC 6698 §2, their
errata (none verified) as listed by the errata database; RFC 8689 §2 and §4.2.1. DNSSEC is not validated here: the `AD`
bit of a resolver on loopback is believed, which RFC 7672 §2.1.3 and RFC 4035 §4.9.3 allow only for a resolver trusted
over a path that cannot be tampered with. Not done: the `TLS-Required: No` header field of RFC 8689, matching a bare
`DANE-TA` public key against a chain that lacks its certificate (RFC 7671 §5.2.3, which does not require it), and DANE
for a smarthost.

## Read for MTA-STS when sending (2026-12-13)

RFC 8461 §2 (with DANE), §3.3, §3.4, §4, §5, §5.1; errata as in the table. Not done: the proactive refresh of §3.3 for
domains nothing is being sent to, and the failure reports of §6 (they belong to TLS reporting).

## Read for direct delivery (2026-12-13)

| Section | What it governs |
|---|---|
| RFC 5321 §5.1 (errata 1683, 2578, 4198 verified) | `MX` lookup, `CNAME`, the implicit MX, preference and equal preferences, discarding what is preferred no more than this host, trying more than one address |
| RFC 5321 §4.5.4.1 | delaying a destination that failed, one copy for the recipients at one server, limited concurrency, give-up time |
| RFC 5321 §6.3 | loop detection |
| RFC 7505 §3, §4 (no errata) | the null MX and its status 5.1.10 |
| RFC 3463 §3.2, §3.5 | 5.1.2, 5.4.4, 5.4.6 |
| RFC 7435 §3 | opportunistic TLS: unauthenticated encryption is preferred to none |
| RFC 8689 §4.2.1 (no verified errata) | what a message that requires TLS needs of an `MX` host |
| RFC 1047 | the duplicate a connection lost before the final reply can cause |

`TLS-Required: No` (RFC 8689 §4.2.2) changes nothing: opportunistic delivery already goes without TLS where TLS
cannot be had, and a policy that requires TLS is not set aside at a sender's asking.

## Read for REQUIRETLS

RFC 8689 §2 to §5 and §8.1, §8.2; errata as in the table. The next hop is the operator's smarthost, so the `MX`
validation of §4.2.1 (DNSSEC or MTA-STS) does not arise (for direct delivery, see its section), and with one host and no list of `MX` hosts to work through, a
TLS failure ends the message. Not followed: §4.2.2, for `TLS-Required: No`, would send without TLS where TLS cannot be
had; the relay never does (`docs/config.md`). The header field is otherwise passed on unread.

## Read for internationalized domain names

RFC 8616 §3 to §6 and RFC 5891 §5. A U-label becomes an A-label before a lookup or a comparison (SPF, DKIM `d=`, `s=`
and `i=`, DMARC, ARC, `Authentication-Results`); a DKIM hash is over the header as written; a term that would expand a
non-ASCII local-part matches nothing. **Not done:** the tests of RFC 5891 §5.4 (NFC, disallowed and unassigned code
points, context and bidi rules), which it requires before a lookup and which need the Unicode tables; only case is
mapped, and `--` in the third and fourth place and the other full stops are refused. A string that is no U-label is
looked up under a name that should not exist, which a wildcard zone would still answer. The signer writes `d=` in
whichever form it is given; the server's configuration gives A-labels, which RFC 8616 §5 allows but does not prefer.

## Read for chunking

RFC 3030 §2 and §3 (erratum 349 is in §4), RFC 2033 §4.3, RFC 3463 §3.7. A refused chunk is read and discarded before
the reply; after it the transaction wants `RSET`. A refused `BDAT LAST` ends the transaction. Choices: bare CR or LF
refuses text that came by `BDAT` as it does after `DATA`, and a missing final CRLF is added; of a binary message the
header section is held to the same; a size that is no 64-bit number closes the connection. The client sends one chunk,
the last. Nothing converts a binary message for a server without `BINARYMIME` (§3, the third option).

## Read for LMTP

RFC 2033 §4 and §5 (no errata) and RFC 3848 §1 (no errata) for the `LMTP`, `LMTPS` trace names. `PIPELINING`,
`ENHANCEDSTATUSCODES` and `8BITMIME` are offered as §5 asks. Choices: the refusals of one message count as one error,
after its last reply; the hosted server writes its replies together once every copy is stored, where §5 says it SHOULD
flush between slow deliveries; it listens on loopback only, stricter than the "SHOULD NOT" for wide area networks.

## Read for streaming (2026-12-13)

RFC 5321 §4.5.3.1.7 (no errata on it): a server must take message content of at least 64K octets, should avoid limits
of its own where it can, and should implement `SIZE`. It says nothing of how a message is held. Choices: the header
section, which is what has to be looked at as a whole, is limited to 1 MiB and the body only by `max-message-size`; a
refusal found after data has been written down discards it, and the reply is the one a whole message would have had.

## Read for relaying (2026-12-12)

| Section | What it governs |
|---|---|
| RFC 5321 §4.5.4.1 | queue, retry intervals, give-up time |
| RFC 5321 §6.1 | responsibility after 250, the notification and its null path |
| RFC 3464 §2 (errata 2965, 8285, both editorial) | the report's parts and fields; `delayed` and `Will-Retry-Until` (§2.3.3, §2.3.9) |
| RFC 6522 §3 (no errata) | `multipart/report` |
| RFC 3463 §3.5 | 4.4.7, delivery time expired |
| RFC 7817 §3 (no errata) | what the client checks in the certificate |
| RFC 5280 §6, RFC 9525 | not read here: implemented and recorded by `certpath` |

## Read for AUTH and submission (2026-12-12)

| Section | What it governs |
|---|---|
| RFC 4954 §4, §6, §7, §9 (errata 5224 and three editorial) | the exchange, reply codes, `ESMTPSA`, dropping after failures |
| RFC 6409 §4, §6, §8 | 554 for unqualified domains in the envelope and the address fields, 530, sender rights, `Message-ID` |
| RFC 5322 §3.4, §3.6.2, §3.6.3, §3.6.6, §4.4, §4.5 (verified errata read, none on these) | which fields hold addresses, and their syntax with the obsolete forms |
| RFC 4616 §2 (one editorial erratum) | the `PLAIN` message and `authzid` |
| RFC 7677 §4 | the iteration count |
| RFC 3463 §3.2 | 5.1.2 and 5.1.8 |
| RFC 8314 §3.3 | port 465; a submission port implements `AUTH` |

## Read for the server crate (M2, 2026-12-12)

| Section | What it governs |
|---|---|
| RFC 5321 §3.1, §3.8; RFC 7504 §3 | refusing at the greeting; when a server may close |
| RFC 5321 §2.4, §4.1.1.3, §4.1.2, §4.5.1 | local-part case, `postmaster` |
| RFC 5321 §4.2.5, §6.1 | 250 only when the message is stored |
| RFC 5321 §4.4; RFC 3848 §1; RFC 5322 §3.3; RFC 8314 §4.3 | trace fields and their date |
| RFC 5321 §6.3 | loop detection, at least 100 `Received` fields |
| RFC 5321 §4.5.3.2, §7.8 | timeouts and limits; the per-command minimums of §4.5.3.2 are what a sender waits for each reply (read 2026-12-14) |
| RFC 4291 §2.5.1, §2.5.5.2 | grouping IPv6 peers, mapped IPv4 |
| RFC 5321 §4.3.2, §4.5.3.1.10; RFC 3463 §3.5, §3.6 (2026-12-14; no verified errata on these) | 451 at `MAIL` and `RCPT` and `X.4.3` while the directory cannot answer; 452 and `X.5.3` past the mailboxes of one delivery |

Read for the mailbox quota (2026-12-25; no errata on RFC 1870 or RFC 2033, none verified on RFC 3463 §3.3):

| Section | What it governs |
|---|---|
| RFC 3463 §3.3 | `X.2.2` mailbox full, a persistent transient failure; `X.2.3` message length past a per-mailbox limit, permanent |
| RFC 5321 §4.2.2, §4.3.2, §4.5.3.1.10 | 452 and 552, at `RCPT` and after `DATA` |
| RFC 1870 §6 | refusing a declared size at `RCPT` for one recipient, 452 or 552; no 552 after the data that the declared size did not foretell (should) |
| RFC 2033 §4.2 | a reply for each recipient; its example answers 452 for a recipient over quota |
| RFC 5321 §4.5.1, §6.1 | every reasonable effort for `postmaster`; a notification is not to be lost |

## Read for sender authentication (2026-12-13)

| RFC | For | Sections read | Errata that changed the code |
|---|---|---|---|
| 7208 | `smtpkit::spf` | §2 to §8, §11, §12, appendix A | 4001, 4453 (held), 6216, 4751 (reported) |
| 8616 | `smtpkit::spf`, `smtpkit::dkim`, `smtpkit::dmarc`, `smtpkit::lookup` | §3 to §6 | none on file |
| 6376 | `smtpkit::dkim` | §2.8, §2.11, §3, §5.3 to §5.6, §6, §8 | 5252, 8998, 5070, 5839, 3017 (held) |
| 8301 | `smtpkit::dkim` | §3 | |
| 8463 | `smtpkit::dkim` | §3 to §6, appendix A | |
| 8058 | `smtpkit::dkim`, the fields signed by default | §4 | |
| 9989 | `smtpkit::dmarc` | §3.2, §4.4 to §4.10, §5.3, §5.4, §7 to §9, §11, appendices A and B | 9295 (held); 9235, 9236, 9237 (rejected) |
| 1034, 1035, 2181, 2308, 3596, 5452, 6604, 6891, 7505, 7766 | `smtpkit-resolver` | 1034 §3.6.2; 1035 §3.3.11, §3.5, §5.1; 2181 §9; 2308 §2; 3596 §2.5; 5452 §9; 6604 §3; 6891 §7; 7505 §3; 7766 §5 | |
| 8601 | `smtpkit-server`, the results field and the removal of forged ones | §2.2, §2.5, §2.7.1 to §2.7.3, §3, §4, §5, appendix B.4 by grep | 6026, 6027, 6790 (reported); none verified |
| 9989 | `smtpkit-server`, what to do on a failure | §5.4 | |
| 6376 | `smtpkit-server`, what is signed on submission | §5 | |
| 9520, 7686, 6761, 6762 | `smtpkit-resolver`, through dnskit's stub resolver | 9520 §3.1, §3.2; 7686 §2; 6761 §6.3, §6.4; 6762 §3 | |

## Read for ARC (2026-12-13)

RFC 8617, The Authenticated Received Chain (ARC) Protocol: Experimental, current. No verified errata; two reported
(7910: `FWS` for `CFWS` before the message signature's instance, not followed, comments are read; 8357: a missing
reference).

| RFC | For | Sections read | What it decided |
|---|---|---|---|
| 8617 | `smtpkit::dkim`, `arc` | §3, §4, §5, §9, §11, appendix B | the three fields, instances 1 to 50, the validator's steps, what each seal covers, `cv=fail` |
| 8617 | `smtpkit-server` | §6, §7.2, §10 | the `arc` method, `smtp.remote-ip`, `header.oldest-pass`; no override of DMARC |
| 5322 | `smtpkit::dkim`, `arc` | §3.2.2 (no errata) | comments around the instance tag |
| 8601, 2045 | `smtpkit-server` | 8601 §2.2; 2045 §5.1, `tspecials` by grep | an IPv6 address is a quoted value |

Choices where the text leaves room: `ed25519-sha256` is accepted as in DKIM, though RFC 8617 does not mention it; a
message signature with unsigned body under `l=` does not verify; one naming an ARC field in `h=` does not either; the
instance tag must come first, as the ABNF has it. No ARC chain from another implementation has been tested, and the
example of appendix B cannot be, having no keys.

The server seals nothing. §5 has an ARC Sealer add a set when it sends onward a message it did not originate, and
this host sends on only what authenticated submitters hand in, which originates here and is not assessed. §5.1.5
allows an ADMD to seal all the mail it receives; received mail is only stored here, so no sealed copy would leave the
host. Sealing belongs with whatever first sends received mail on.

## Read for revocation (2026-12-13)

RFC 5280 §6.3 to §6.3.2 and the end of §6.3.3: the inputs and state of CRL processing, and that a status still not
determined after every CRL is `UNDETERMINED`. The algorithm itself, and the judging of OCSP answers (RFC 6960), are
`certpath`'s, with its own record of what it read and the errata; `certpath-fetch` does the fetching. Choices here:
`UNDETERMINED` refuses by default; only the smarthost's certificate is in question, so only the relay asks; it asks
after the name and the handshake signature are accepted, so only what a trusted authority wrote is fetched; OCSP
stapling is not read.

## Read for internationalized mail (2026-12-13)

RFC 6531 whole (one verified erratum, 7580: it extends the `Mailbox` of RFC 5321 rather than updating that RFC).
§3.2: what a server offering it accepts, and what a client may not send to one that does not; §3.4: when the client
asks for it; §3.5: 5.6.7 and 5.6.9; §3.7.1: `EHLO` names stay ASCII; §3.7.3 and §4.3: trace fields and the `with`
types; §3.7.4: replies stay ASCII. RFC 6533 §3 and §4 (no errata): the `utf-8` address type, which a server offering
`SMTPUTF8` and `DSN` must accept in `ORCPT`, and the three `message/global` media types. RFC 6532 §3 gives UTF-8 to
header fields (verified erratum 3153, editorial).

Choices: a message needs `SMTPUTF8` when an address is not ASCII or its header section is UTF-8 that is not ASCII,
whatever its sender said on `MAIL`; the header fields of body parts are not examined; a header section that is not
UTF-8 is sent on as before. Not followed: §3.7.3 asks (SHOULD) for U-labels in a new trace field of such a message;
domains are written as they arrived. No downgrading (§3.2 allows rejecting instead).

## Read for delivery status notifications (2026-12-13)

| Section | What it governs |
|---|---|
| RFC 3461 §3, §4, §5.1, §5.4 (verified errata 269, 686, 5575, 8224, 9301) | the four parameters, their syntax, sizes and errors |
| RFC 3461 §5.2 | what is passed on, what is reported for local delivery, relaying to a server without `DSN`, delay, failure |
| RFC 3461 §6, §8 | `RET`, the fields of the report, the null return path |

Choices where the text leaves room: `DSN` is offered on submission only, so that no report can be aimed at a forged
address; a recipient without `NOTIFY` may get a delay notice; `ORCPT` is not added when relaying; `NOTIFY=NEVER`
recipients are not sent apart with a null return path to a smarthost without `DSN` (§5.2.2, a MAY); the postmaster is
not told of failures that are not reported (§5.2, a SHOULD for the null path: the log records those). Held erratum
4222 (local policy may look at the parameters) changes nothing here.

## Read for MTA-STS (2026-12-13)

RFC 8461, Proposed Standard, current; `smtpkit::mtasts`. No verified errata, four reported (6253, 6285, 6525, 7282).

| Section | What it governs |
|---|---|
| §3.1, §3.2 | the record and the policy file, their grammar, repeated and unknown fields |
| §3.3, §3.4 | the HTTPS answer (200, `text/plain`, 64 KiB), no redirects, the cache, refresh, smarthosts and subdomains |
| §4, §5, §5.1 | matching an MX name, the certificate, the three modes, no permanent failure without asking again |
| §6, §8 | what is reportable, delegation and removal |

Choices where the text leaves room: a record has to begin with `v=STSv1;`, as the text on selecting records says and
reported erratum 6285 would make the grammar say, although the grammar allows white space before the `;`; a `max_age`
above 31557600 is cut to it (the grammar allows ten digits, reported erratum 7282); empty lines in a policy are passed
over, which the grammar does not provide for; an answer with no `Content-Type` is refused.

## Read for TLS reports (2026-12-13)

RFC 8460, Proposed Standard, current; `smtpkit::tlsrpt`. Verified erratum 8070 (the reporter, not the receiver, chooses
the endpoint); held 5889 and 6241; reported 8303; rejected 8582.

| RFC | Sections read | What it governs |
|---|---|---|
| 8460 | §3, §4, §5 | the record, the JSON members and result types, the file name, gzip, the message and its fields |
| 1951 | §3.2 (two reported errata) | DEFLATE blocks and the fixed codes, in `smtpkit::report` |
| 1952 | §2, §8 (verified erratum 7517, editorial) | the gzip member and its CRC |
| 6068 | §2 (verified errata 4020, 7919) | the address of a `mailto` URI |
| 3339 | §5.6 | the report's date and time |
| 7493 | §2 | I-JSON: UTF-8, no noncharacter, the range of numbers |
| 8259 | §7 (verified erratum 5318) | escaping in strings |

In `smtpkit-server` (also §4.1 to §4.3 and §5.3 to §5.6): reports go out within four hours of the day's end; `https`
destinations are verified, though §3 allows ignoring certificate errors; `dane-required` does not arise, `tlsa-invalid`
is for records none of which is usable, and an expired certificate is reported as `certificate-not-trusted`.
`sending-mta-ip` and `receiving-mx-helo` are left out. Retries of §5.5 are for `https`; a report by mail is retried as
the queue retries mail.

Choices where the text leaves room: `mx-host` is written as an array, as §4.4 says it is (appendix B shows a string,
held erratum 6241); the report covers the caller's two seconds inclusive; a destination with an unencoded `!` is passed
over. The gzip output was compared by hand with Python's `gzip` module; no receiver of reports has been tried.

## Read for feedback reports (2026-12-13)

RFC 5965, Proposed Standard, current, updated by 6650; `smtpkit::feedback`. Verified erratum 4421 (an example), held
3120 (the third part where the message was never received), reported 5446, rejected 7091.

| RFC | Sections read | What it decided |
|---|---|---|
| 5965 | §2, §3, §4, §7, §8, appendix B | the three parts, the fields and how often each may appear, ignoring unknown ones, refusing what deviates |
| 6650 | §4, §5 (no errata) | an unknown `Feedback-Type` is no error |

Choices where the text leaves room: all three parts are required, though held erratum 3120 would let the third be
absent; a path without angle brackets is taken; `Source-IP` is taken as an address literal or a bare IPv6 address;
addresses and domains are handed over unvalidated. No report from another implementation has been tried.

## Read for DMARC aggregate reports (2026-12-13)

RFC 9990, Proposed Standard, current, obsoletes 7489; `smtpkit::dmarc_report`. No errata.

| Text | Sections read | What it decided |
|---|---|---|
| RFC 9990 | §3, §4, appendices A and B | the elements and their order, one report a Policy Domain, the override reason, 100 signatures and their priority, the file name, subject and message, external destinations |
| RFC 9989 | §4.10.2, through `find_organizational_domain` in `smtpkit::dmarc` | what is external |
| XML 1.0 (Fifth Edition), W3C | §2.2, §2.4 | which characters may be written and which are escaped |
| RFC 1951, 1952, 6068 | as for TLS reports | gzip and `mailto` |

Choices where the text leaves room: `sp` and `np` are written with their defaults; `fo` is left out; the XML is
compared with the schema by reading it, not by a validator; a URI that is not `mailto` is passed over; an override in
a `_report._dmarc` record that is not a `mailto` on the same host stops the destination. No report consumer has been
tried.

## Read for one-click unsubscription (2026-12-13)

RFC 8058, Proposed Standard, current. Three verified errata (5117 and 8927 on the boundary in the §8.3 example, 5559
editorial), none changing what a sender writes.

| Text | Sections read | What it decided |
|---|---|---|
| RFC 8058 | §1 to §8 | one `https` URI that says whom and which list, `List-Unsubscribe-Post`, both under DKIM, a component hard to forge |
| RFC 2369 | §2, §3.2 (no errata) | the URI in angle brackets |
| RFC 8439 | not read here: implemented and recorded by `cryptokit` | the seal of the token |

Choices: the token is the list and recipient sealed, not an identifier looked up, so nothing is stored; no `mailto`
alternative is written; a list message that already has either field is refused rather than rewritten.

## Read for taking in feedback reports (2026-12-13)

| Text | Sections read | What it decided |
|---|---|---|
| RFC 5965 (verified erratum 4421, an example) | §2, §3, §4, §8 | a report is a claim: vet its origin, take no action on it, ignore what deviates |
| RFC 6650 (no errata) | §4, §5 | reports are taken as ordinary mail, an unknown `Feedback-Type` is not refused |

Choices: the origin is vetted with DKIM against a list, one of the schemes §8.2 names; the reported mail is known by a
sealed header field and not by re-verifying its DKIM signature, which a header-only or redacted copy cannot pass;
a report that is set aside is still delivered, not refused.

## Read for sending aggregate reports (2026-12-13)

| Text | Sections read | What it decided |
|---|---|---|
| RFC 9990 (no errata) | §3.1.1.9, §3.5, §4, §7 | a day per period, DKIM so the report passes DMARC, external destinations checked, recipients left out of rows |

Choices: reports go by mail only, through the queue to the smarthost, so the TLS the report asks of its transport is
assured only as far as the smarthost; what is counted is not kept across a restart.

## Read for the record questions (2026-12-27)

`RecordLookup` in `smtpkit::lookup`, answered by `smtpkit-resolver`.

| Text | Sections read | What it decided |
|---|---|---|
| RFC 1035 (errata of §3.3.13: one, a typo) | §3.3.9, §3.3.13 | the fields of `MX` and `SOA` |
| RFC 2181 (none on these sections) | §6.1, §10.1 | a zone has one `SOA`, so two are a failure; an alias has no other data |
| RFC 7505 (no errata) | §3 | a null MX is preference 0 and `.` |
| RFC 8659 (verified erratum 5934, on §7; held 7139, on the §4.2 ABNF: neither touches the record) | §3, §4.1 | the record's layout, the tag's characters, reserved flags passed on for the caller to ignore, climbing left to the caller |
| IANA DNS parameters | RR TYPE 257 | the `CAA` type code |

Choices: `CNAME` is followed as for every other question; a `CAA` record that cannot be read fails the whole set, since
dropping it could hide a restriction; the value of a `CAA` record is handed over uninterpreted.

## Read for sending one message (2026-12-28)

No verified errata on these sections.

| Section | What it governs |
|---|---|
| RFC 8314 §3.3 | implicit TLS on 465 and `STARTTLS` on 587; the client validates the certificate as RFC 7817 says |
| RFC 5321 §4.1.4 | an address literal as the `EHLO` argument where there is no host name to give |
| RFC 5321 §6.1 | what a 250 takes on, and why a lost reply leaves the outcome unknown |
| RFC 7468 §5.2 | explanatory text between the certificates of a bundle |


Read for the message `send` writes (2026-12-28; no verified errata on RFC 5322 §3.6.1, §3.6.3 or §3.6.4, or on RFC 2046
§4.5.1 and §5.1.3):

| Section | What it governs |
|---|---|
| RFC 5322 §3.6.1, §3.6.3, §3.6.4 | the date; `Bcc` recipients sent a copy with no `Bcc` field (the first method of §3.6.3); a unique `Message-ID` with a domain on its right |
| RFC 2046 §4.5.1, §5.1.3 | `application/octet-stream` for what has no type of its own; `multipart/mixed` for attachments |
| RFC 1870 §6 | the message's size is declared, and one over the server's is not sent |

## Read for the sending limits (2026-12-28)

No verified errata on RFC 3463 §3.8 or RFC 6409 §6.1). RFC 3463 §3.8 gives no code for a sending limit and says `X.7.1` is useful only as a permanent error, so the refusal is `451 4.7.0` with a text of its own. The IANA registry of RFC 5248 could not be read.

| Source | Used for |
|---|---|
| RFC 3463 §3.8 | `4.7.0`, a temporary refusal by policy |
