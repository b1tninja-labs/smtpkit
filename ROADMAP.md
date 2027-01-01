# smtpkit roadmap: the obligation matrix and the open decisions

Written 2026-12-12. Rows are `Status | Obligation | Anchor | Test`; the row id leads the Obligation cell. `PLAN.md` holds
scope, `docs/rfc-map.md` the RFC spine. An anchor is where to read, not proof that every word of the obligation was
checked there; read it and its errata before building an open row.

The first use is hosting a server that receives mail, so the order is server first.

## Milestones

| Milestone | Ends with | State |
|---|---|---|
| M1 | the receiving state machine and the wire codec, sans I/O | built |
| M2 | a server that can be hosted: sockets, TLS, storage, trace, limits, submission | built, with `AUTH`, submission, and sending on through a smarthost or directly, with delivery reports, in memory that does not grow with a message |
| M3 | the sending client, one transaction | built |
| M4 | DSN, chunking, REQUIRETLS, LMTP | built |
| M5 | webmail (`../mxweb`): the store contract it reads | open |
| M6 | SPF, DKIM, DMARC, ARC, MTA-STS, DANE and the reports around them | open |

## M1 receiving server

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.server.hello`: greeting, `EHLO` with only the implemented extensions, `HELO`, and 503 for `MAIL` before either. | RFC 5321 §3.1, §4.1.1.1, §4.1.4 | `crates/smtpkit/tests/server.rs::greeting_and_hello` |
| [ok] | `smtp.server.transaction`: `MAIL`, `RCPT`, `DATA` and the final dot, the caller deciding the sender, each recipient and the stored message, the envelope and unstuffed content handed over. | RFC 5321 §3.3, §4.5.2, D.1 | `crates/smtpkit/tests/server.rs::rfc5321_d1_transaction` |
| [ok] | `smtp.server.default_deny`: a decision that is not made is a refusal, so a caller with no policy relays and stores nothing. | RFC 5321 §3.3, §4.2.5 | `crates/smtpkit/tests/server.rs::undecided_is_refused` |
| [ok] | `smtp.server.decisions`: an answer that does not fit what is pending, or a success code used to refuse, is an error that changes nothing. | RFC 5321 §4.2 | `crates/smtpkit/tests/server.rs::answers_must_fit_what_is_pending` |
| [ok] | `smtp.server.recipients`: a recipient limit of at least 100, answered 452 beyond it. | RFC 5321 §4.5.3.1.8, §4.5.3.1.10 | `crates/smtpkit/tests/server.rs::recipient_limit` |
| [ok] | `smtp.server.errors`: errors and refused recipients are counted and the connection is closed with 421 past the limit. | RFC 5321 §3.8, §7.8 | `crates/smtpkit/tests/server.rs::too_many_errors_close` |
| [ok] | `smtp.server.size`: `SIZE` is offered and checked, and data over the limit is read to its end, discarded and answered 552. | RFC 1870 §3, §5, §6 | `crates/smtpkit/tests/server.rs::size_limit` |
| [ok] | `smtp.server.lines`: command lines are limited to 512 octets and text lines to 1000, and a line with no end closes the connection. | RFC 5321 §4.5.3.1.4, §4.5.3.1.6 | `crates/smtpkit/tests/server.rs::line_limits` |
| [ok] | `smtp.server.smuggling`: only CRLF ends a line and only `<CRLF>.<CRLF>` ends data; a bare CR or LF closes the connection and nothing is delivered. | RFC 5321 §2.3.8, §4.1.1.4 | `crates/smtpkit/tests/server.rs::smuggling_is_refused` |
| [ok] | `smtp.server.starttls`: `STARTTLS` hands the handshake to the caller, then forgets the greeting and transaction and is not offered again. | RFC 3207 §4, §4.2 | `crates/smtpkit/tests/server.rs::starttls_resets_the_session` |
| [ok] | `smtp.server.starttls_injection`: octets pipelined behind `STARTTLS`, or offered before the handshake ends, close the connection and are never read as protected. | RFC 3207 §4, §6 | `crates/smtpkit/tests/server.rs::starttls_plaintext_injection_is_refused` |
| [ok] | `smtp.server.commands`: `RSET`, `NOOP`, `QUIT`, `VRFY`, `HELP`, refused `EXPN` and unknown commands, ordering errors and a 421 shutdown. | RFC 5321 §4.1.1, §4.3.2, §4.5.1 | `crates/smtpkit/tests/server.rs::other_commands` |
| [ok] | `smtp.server.pipelining`: pipelined commands are answered in order and wait while a decision is pending. | RFC 2920 §3.2 | `crates/smtpkit/tests/server.rs::pipelined_commands_wait_for_decisions` |
| [ok] | `smtp.server.bdat`: where `CHUNKING` is not offered, `BDAT` closes the connection before its chunk can be read as commands. | RFC 3030 §2 | `crates/smtpkit/tests/server.rs::unoffered_bdat_closes` |
| [ok] | `smtp.server.mail_params`: `SIZE`, `BODY` and their errors; unknown `MAIL` and `RCPT` parameters are answered 555. | RFC 5321 §4.1.1.11; RFC 6152 §2 | `crates/smtpkit/tests/server.rs::mail_parameters` |
| [ok] | `smtp.server.smtputf8`: `SMTPUTF8` is opt-in, and UTF-8 addresses are refused without the parameter. | RFC 6531 §3.1, §3.5 | `crates/smtpkit/tests/server.rs::smtputf8_addresses` |
| [ok] | `smtp.server.auth`: the `AUTH` exchange is carried as opaque base64, only inside TLS by default, with 530 where authentication is required and secrets hidden from `Debug`. | RFC 4954 §4, §6; RFC 6409 §4.3 | `crates/smtpkit/tests/server.rs::auth_exchange_is_carried` |
| [ok] | `smtp.server.split`: the dialogue is the same however the input is split. | RFC 5321 §2.4 | `crates/smtpkit/tests/server.rs::any_split_gives_the_same_dialogue` |
| [ok] | `smtp.server.backlog`: input left unread is bounded. | RFC 5321 §7.8 | `crates/smtpkit/tests/server.rs::unread_input_is_bounded` |
| [ok] | `smtp.path.syntax`: mailboxes, quoted local parts, address literals and source routes (dropped) parse, and bad forms are refused. | RFC 5321 §4.1.2, §4.1.3 | `crates/smtpkit/tests/codec.rs::paths_and_mailboxes` |
| [ok] | `smtp.path.limits`: local part 64, domain 255, label 63 and path 256 octets. | RFC 5321 §4.5.3.1.1 to §4.5.3.1.3; RFC 1035 §2.3.4 | `crates/smtpkit/tests/codec.rs::address_limits` |
| [ok] | `smtp.command.roundtrip`: every command is written and read back unchanged. | RFC 5321 §4.1.1 | `crates/smtpkit/tests/codec.rs::commands_round_trip` |
| [ok] | `smtp.command.syntax`: verbs are case insensitive, trailing white space is tolerated and every other deviation is refused. | RFC 5321 §2.4, §4.1.1, §4.1.2 | `crates/smtpkit/tests/codec.rs::command_syntax` |
| [ok] | `smtp.command.injection`: a caller value that would change what is read (CR, LF, NUL, a stray space) is not written. | RFC 5321 §2.3.8 | `crates/smtpkit/tests/codec.rs::writing_refuses_injection` |
| [ok] | `smtp.reply.parse`: multiline replies and enhanced status codes are read. | RFC 5321 §4.2.1; RFC 2034 §4; RFC 3463 §2 | `crates/smtpkit/tests/codec.rs::replies_multiline_and_enhanced` |
| [ok] | `smtp.reply.hostile`: differing codes, bad codes, bare LF, endless and over-long replies are permanent errors. | RFC 5321 §4.2, §4.5.3.1.5 | `crates/smtpkit/tests/codec.rs::hostile_replies` |
| [ok] | `smtp.reply.write`: replies are written with the enhanced code on every line, and text that could inject is refused. | RFC 2034 §4; RFC 5321 §4.2 | `crates/smtpkit/tests/codec.rs::replies_written` |
| [ok] | `smtp.ehlo.parse`: `EHLO` keywords and their parameters are read without regard to case. | RFC 5321 §4.1.1.1 | `crates/smtpkit/tests/codec.rs::ehlo_keywords` |
| [ok] | `smtp.data.stuffing`: dot-stuffing in both directions with size and line limits; bare CR or LF is never written. | RFC 5321 §4.5.2, §4.5.3.1.6 | `crates/smtpkit/tests/codec.rs::data_is_stuffed_and_bounded` |
| [ok] | `smtp.xtext`: xtext encodes and decodes. | RFC 3461 §4 | `crates/smtpkit/tests/codec.rs::xtext` |
| [ok] | `smtp.hostile.garbage`: no input makes a parser or a state machine panic. | RFC 5321 §7.8 | `crates/smtpkit/tests/hostile.rs::garbage_never_panics` |

## M2 hosting

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.host.driver`: a new crate with the only I/O: a listener and a server binary driving `Server` over sockets, with timeouts of at least 5 minutes per command and a 421 on shutdown. | RFC 5321 §3.8, §4.5.3.2.7 | `crates/smtpkit-server/tests/driver.rs::stopping_tells_open_connections_421` |
| [ok] | `smtp.host.tls`: `STARTTLS` and implicit TLS through `tlskit` with a certificate and key the operator supplies. | RFC 3207 §4; RFC 8314 §3.3 | `crates/smtpkit-server/tests/tls.rs::starttls_delivers_and_the_trace_names_the_suite` |
| [ok] | `smtp.host.recipients`: the binary takes its local domains and mailboxes from configuration, accepts postmaster for each, and relays for nobody unauthenticated. | RFC 5321 §4.5.1 | `crates/smtpkit-server/tests/driver.rs::nothing_is_relayed_and_unknown_mailboxes_are_refused` |
| [ok] | `smtp.host.delivery`: a storage hook, and a first maildir-like store: 250 only after the message is durable, 451 when storing fails. | RFC 5321 §4.2.5, §6.1 | `crates/smtpkit-server/tests/driver.rs::success_is_said_only_after_the_store_succeeds_and_failure_is_temporary` |
| [ok] | `smtp.host.delivery.windows`: on Windows the rename into `new` and new directories are flushed too, before 250 (D7). | RFC 5321 §6.1 | `crates/smtpkit-server/tests/store.rs::delivery_windows` |
| [ok] | `smtp.host.received`: a `Received` line is prepended with the date, the peer address, the `EHLO` name and the `with` type, and `Return-Path` on final delivery. | RFC 5321 §4.4; RFC 3848 §1; RFC 8314 §4.3 | `crates/smtpkit-server/tests/driver.rs::a_message_reaches_each_mailbox_with_trace_fields` |
| [ok] | `smtp.host.received.tls`: a message received over TLS is marked `ESMTPS` and names the cipher suite. | RFC 8314 §4.3; RFC 3848 §1 | `crates/smtpkit-server/tests/tls.rs::starttls_delivers_and_the_trace_names_the_suite` |
| [ok] | `smtp.host.received.auth`: a message submitted after `AUTH` inside TLS is marked `ESMTPSA`. | RFC 3848 §1; RFC 4954 §7 | `crates/smtpkit-server/tests/submission.rs::the_client_authenticates_and_submits` |
| [ok] | `smtp.host.received.utf8`: a message whose `MAIL` carried `SMTPUTF8` is traced `with` the `UTF8SMTP` or `UTF8LMTP` name of its session; domains are written as they arrived, not turned into U-labels. | RFC 6531 §3.7.3, §4.3 | `crates/smtpkit-server/tests/trace.rs::received_utf8` |
| [ok] | `smtp.host.utf8`: the server offers `SMTPUTF8`, matches a U-label domain to its A-labels (local names stay ASCII), accepts a `utf-8` `ORCPT` and sends such mail on with `SMTPUTF8`; its reports use the `message/global` types where a part is not ASCII. | RFC 6531 §3.2, §3.4; RFC 6533 §3, §4 | `crates/smtpkit-server/tests/relay.rs::internationalized_mail_goes_on_with_smtputf8` |
| [ok] | `smtp.host.utf8.refuse`: a message with a non-ASCII address or UTF-8 header fields is not sent to a smarthost without `SMTPUTF8`; it is reported with 5.6.7 or 5.6.9, and nothing is downgraded. | RFC 6531 §3.2, §3.5 | `crates/smtpkit-server/tests/relay.rs::internationalized_mail_is_not_given_to_a_server_without_smtputf8` |
| [ok] | `smtp.host.loops`: a message with 100 or more `Received` fields is refused. | RFC 5321 §6.3 | `crates/smtpkit-server/tests/driver.rs::a_looping_message_is_refused_and_not_stored` |
| [ok] | `smtp.host.limits`: connections in total and per address, commands, messages and octets per time, and a minimum data rate are bounded. | RFC 5321 §7.8 | `crates/smtpkit-server/tests/driver.rs::too_many_connections_and_commands_are_answered_421` |
| [ok] | `smtp.host.refuse`: a connection can be refused at the greeting with 554 or 521 while still answering `QUIT`. | RFC 5321 §3.1; RFC 7504 §3 | `crates/smtpkit/tests/server.rs::refused_at_the_greeting_serves_only_quit` |
| [ok] | `smtp.host.bounce`: recipients a queued message cannot reach are reported to the submitter in one delivery status notification with the null reverse path, returning the header section, or the whole message only where `RET=FULL` asked for it. | RFC 5321 §6.1; RFC 3464 §2; RFC 6522 §3 | `crates/smtpkit-server/tests/relay.rs::a_refused_recipient_is_reported_to_the_submitter` |
| [ok] | `smtp.host.bounce.loop`: a message sent from the null path is never reported on. | RFC 5321 §6.1 | `crates/smtpkit-server/tests/relay.rs::a_report_is_never_reported_on` |
| [ok] | `smtp.host.auth`: `AUTH PLAIN` over TLS is checked with `mxkit::sasl` against a credential hook, the built-in one holding no password. | RFC 4954 §4, §6; RFC 4616 §2 | `crates/smtpkit-server/tests/submission.rs::plain_is_checked_against_the_stored_keys` |
| [ok] | `smtp.host.auth.limits`: the third failed authentication closes the connection, and a peer past its failures per window has no password looked at. | RFC 4954 §9 | `crates/smtpkit-server/tests/submission.rs::wrong_passwords_are_limited_for_a_peer` |
| [ok] | `smtp.server.auth_failures`: the state machine counts 535 refusals, not temporary ones, and closes at its limit of at least 3. | RFC 4954 §9 | `crates/smtpkit/tests/server.rs::failed_authentication_closes_after_three` |
| [ok] | `smtp.server.auth_line`: an over-long line of an exchange fails with 500. | RFC 4954 §4 | `crates/smtpkit/tests/server.rs::an_over_long_authentication_line_fails_with_500` |
| [ok] | `smtp.host.submission`: submission listeners (`STARTTLS` and implicit TLS) require TLS and authentication; incoming ones offer no `AUTH`. | RFC 6409 §4.3; RFC 8314 §3.3 | `crates/smtpkit-server/tests/submission.rs::starttls_comes_before_auth` |
| [ok] | `smtp.server.qualified`: a submission server answers 554 to an envelope domain of one label. | RFC 6409 §4.2 | `crates/smtpkit/tests/server.rs::submission_requires_qualified_domains` |
| [ok] | `smtp.host.submission.sender`: a submitter sends as their own addresses or with the null path, to local mailboxes only, and a missing `Message-ID` is added. | RFC 6409 §6.1, §8.3 | `crates/smtpkit-server/tests/submission.rs::a_submitter_sends_only_as_themselves_and_only_to_local_mailboxes` |
| [ok] | `smtp.host.submission.headers`: a submitted message whose address header fields hold unqualified domains, or cannot be read, is refused 554 and nothing is stored. | RFC 6409 §4.2; RFC 5322 §3.4, §4.4, §4.5 | `crates/smtpkit-server/tests/submission.rs::header_addresses_need_qualified_domains` |
| [ok] | `smtp.host.submission.relay`: submitted mail for other domains is queued and sent through one configured smarthost, inside TLS. | RFC 6409 §4; RFC 5321 §4.4, §4.5.4.1 | `crates/smtpkit-server/tests/relay.rs::mail_for_elsewhere_goes_through_the_smarthost_inside_tls` |
| [ok] | `smtp.host.relay.authorized`: only an authenticated submitter has mail sent on; the port for arriving mail never relays. | RFC 6409 §4.3 | `crates/smtpkit-server/tests/relay.rs::only_an_authenticated_submitter_has_mail_sent_on` |
| [ok] | `smtp.host.relay.path`: a smarthost whose certificate has no path to a trusted authority is sent nothing. | RFC 7817 §3; RFC 5280 §6 (by `certpath`) | `crates/smtpkit-server/tests/relay.rs::a_certificate_from_another_authority_is_refused` |
| [ok] | `smtp.host.relay.identity`: nor is one whose certificate names another host. | RFC 7817 §3; RFC 9525 | `crates/smtpkit-server/tests/relay.rs::a_certificate_for_another_name_is_refused` |
| [ok] | `smtp.host.relay.auth`: the server authenticates to the smarthost after `STARTTLS` when given credentials. | RFC 4954 §4 | `crates/smtpkit-server/tests/relay.rs::the_smarthost_is_given_the_password_after_starttls` |
| [ok] | `smtp.host.relay.durable`: 250 is said when the message is in the queue, and it is sent after a restart. | RFC 5321 §6.1 | `crates/smtpkit-server/tests/relay.rs::queued_mail_survives_a_restart` |
| [ok] | `smtp.host.relay.down`: a smarthost that cannot be reached is not tried again for every waiting message. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/relay.rs::an_unreachable_smarthost_is_not_tried_for_every_message` |
| [ok] | `smtp.host.relay.schedule`: retry and give-up times are settings, by default 30 minutes and five days. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/relay.rs::relay_settings_must_be_whole` |
| [ok] | `smtp.host.relay.revocation`: a smarthost whose certificate path holds a revoked certificate, by the CRLs and OCSP answers it names, is told nothing; by default (`relay-revocation require`) neither is one whose status cannot be established. | RFC 5280 §6.3 (by `certpath`, fetched by `certpath-fetch`) | `crates/smtpkit-server/tests/relay.rs::a_revoked_certificate_is_refused` |
| [ok] | `smtp.host.relay.revocation.unknown`: where the status cannot be had the message waits and expires, `REQUIRETLS` or not; `if-available` sends it. | RFC 5280 §6.3.3 | `crates/smtpkit-server/tests/relay.rs::a_status_that_cannot_be_had_stops_the_mail_unless_told_otherwise` |
| [ok] | `smtp.host.relay.delayed`: a submitter is told once that a message is waiting, before it is given up on, by a report put in their own mailbox. | RFC 3464 §2.3.3, §2.3.9 | `crates/smtpkit-server/tests/relay.rs::a_waiting_message_is_reported_to_the_submitter_once` |
| [ok] | `smtp.host.stream`: large messages are streamed to the store instead of held in memory: on port 25 with every check, submission with signing, LMTP, local delivery, sending on, and a report that returns the message. | RFC 5321 §4.5.3.1.7 | `crates/smtpkit-server/tests/memory.rs::memory_for_a_message_does_not_grow_with_the_message` |
| [ok] | `smtp.host.stream.refused`: a message refused after part of it has been written down (size, line ends, disk) delivers and leaves nothing. | RFC 5321 §4.2.5, §6.1 | `crates/smtpkit-server/tests/stream.rs::a_late_refusal_delivers_and_leaves_nothing` |
| [ok] | `smtp.host.stream.header`: the header section, which is held in memory, may be at most 1 MiB; a longer one is refused. | RFC 5321 §4.5.3.1.7 | `crates/smtpkit-server/tests/stream.rs::a_header_section_over_a_mebibyte_is_refused` |
| [ok] | `smtp.host.directory`: a program supplies who the local addresses belong to (`Directory`), the table of the configuration file being one implementation; none can drop postmaster. | RFC 5321 §4.5.1 | `crates/smtpkit-server/tests/directory.rs::no_directory_can_drop_the_postmaster` |
| [ok] | `smtp.host.directory.later`: an address that cannot be looked up is answered 451, never as unknown. | RFC 5321 §4.3.2; RFC 3463 §3.5 | `crates/smtpkit-server/tests/directory.rs::an_address_that_cannot_be_looked_up_is_tried_again_and_never_unknown` |
| [ok] | `smtp.host.directory.many`: an address is at most 100 mailboxes and a transaction at most 1000, answered 452 beyond. | RFC 5321 §4.5.3.1.10 | `crates/smtpkit-server/tests/directory.rs::a_transaction_takes_no_more_mailboxes_than_one_delivery` |
| [ok] | `smtp.host.quota`: a delivery may bring a mailbox to its byte quota and not past it; every message file of `new` counts and nothing else; a refused delivery leaves no copy for any recipient. | RFC 3463 §3.3; `docs/store.md` | `crates/smtpkit-server/tests/quota.rs::a_delivery_may_reach_the_quota_and_not_pass_it` |
| [ok] | `smtp.host.quota.count`: what is counted is every message file of `new`, whoever wrote it, and no staged or other file. | `docs/store.md` | `crates/smtpkit-server/tests/quota.rs::what_is_counted_is_every_message_of_new_and_nothing_else` |
| [ok] | `smtp.host.quota.rcpt`: a full mailbox is answered 452 4.2.2 at `RCPT`, and the other recipients are taken. | RFC 1870 §6.4; RFC 3463 §3.3 | `crates/smtpkit-server/tests/quota.rs::a_full_mailbox_is_refused_at_rcpt_and_the_others_are_taken` |
| [ok] | `smtp.host.quota.size`: a declared size that does not fit is answered at `RCPT`: 552 5.2.3 past the whole quota, else 452 4.2.2. | RFC 1870 §6.4; RFC 3463 §3.3 | `crates/smtpkit-server/tests/quota.rs::a_declared_size_is_judged_at_rcpt` |
| [ok] | `smtp.host.quota.data`: what is only known at the end of the data is answered there: 452 4.2.2, or 552 5.2.3 for a message that, as stored, is larger than the quota. | RFC 1870 §6.3; RFC 3463 §3.3 | `crates/smtpkit-server/tests/quota.rs::what_is_only_known_at_the_end_of_the_data_is_answered_there` |
| [ok] | `smtp.host.quota.lmtp`: over LMTP each recipient is answered alone. | RFC 2033 §4.2 | `crates/smtpkit-server/tests/quota.rs::over_lmtp_each_recipient_is_answered_alone` |
| [ok] | `smtp.host.quota.group`: an address of several mailboxes is refused while one is full, and does not refuse a member named by itself. | RFC 2033 §4.2 | `crates/smtpkit-server/tests/quota.rs::a_group_with_a_full_mailbox_does_not_answer_for_a_member_named_by_itself` |
| [ok] | `smtp.host.quota.race`: two deliveries of one process that each fit, and do not fit together, do not both get in. | RFC 3463 §3.3 | `crates/smtpkit-server/tests/quota.rs::two_deliveries_cannot_jointly_pass_the_quota` |
| [ok] | `smtp.host.quota.setting`: `max-account-bytes` is off by default, and the binary applies it. | `docs/config.md` | `crates/smtpkit-server/tests/quota.rs::the_binary_applies_the_quota_it_is_given` |
| [ok] | `smtp.host.quota.notice`: a delivery status notification reaches its submitter whatever the quota. | RFC 5321 §6.1 | `crates/smtpkit-server/tests/relay.rs::a_full_mailbox_still_gets_the_report_of_its_own_mail` |

## Direct delivery

Approved by the owner on 2026-12-13 (D10). Every row is about `smtpkit-server` with `direct on`; the loopback tests
stand in for the public internet, and no exchanger made by others has been tried.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.host.direct`: with `direct on`, submitted mail for other domains goes to the most preferred exchanger of each domain, one transaction with the domain's recipients. | RFC 5321 §5.1, §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::a_domain_gets_one_copy_at_its_most_preferred_exchanger` |
| [ok] | `smtp.host.direct.off`: without it, or a smarthost, nothing is looked up and no recipient elsewhere is accepted. | RFC 5321 §3.3 | `crates/smtpkit-server/tests/direct.rs::without_direct_on_nothing_is_looked_up_or_sent` |
| [ok] | `smtp.host.direct.settings`: `direct` does not go with a smarthost's keys and needs `resolver`, `queue` and `relay-ca`; `direct-private` and `direct-address` need it. | docs/config.md | `crates/smtpkit-server/tests/direct.rs::the_direct_settings_are_checked` |
| [ok] | `smtp.host.direct.authorized`: only an authenticated submitter has mail delivered elsewhere. | RFC 6409 §4.3 | `crates/smtpkit-server/tests/direct.rs::nobody_unauthenticated_has_mail_sent_on` |
| [ok] | `smtp.host.direct.implicit`: a domain without `MX` records is its own exchanger. | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::a_domain_without_mx_records_is_its_own_exchanger` |
| [ok] | `smtp.host.direct.null_mx`: a domain with a null MX is reported at once (`5.1.10`) and nothing connected to. | RFC 7505 §3, §4.1 | `crates/smtpkit-server/tests/direct.rs::a_null_mx_domain_is_given_up_on_at_once` |
| [ok] | `smtp.host.direct.undeliverable`: a domain that does not exist, or has no address by any route, is reported. | RFC 5321 §5.1; RFC 3463 §3.2, §3.5 | `crates/smtpkit-server/tests/direct.rs::a_domain_that_does_not_exist_or_leads_nowhere_is_given_up_on` |
| [ok] | `smtp.host.direct.dns`: mail waits while the resolvers do not answer. | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::mail_waits_while_the_dns_does_not_answer` |
| [ok] | `smtp.host.direct.next`: an exchanger that cannot be used is passed over for the next. | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::a_server_that_will_not_serve_is_passed_over_for_the_next` |
| [ok] | `smtp.host.direct.recipients`: each domain of a message is delivered, and each refused recipient reported, on its own. | RFC 5321 §4.5.4.1; RFC 3464 §2 | `crates/smtpkit-server/tests/direct.rs::each_domain_is_delivered_and_reported_on_its_own` |
| [ok] | `smtp.host.direct.retry`: a deferred recipient, and only that one, is tried again. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::a_recipient_deferred_is_tried_again` |
| [ok] | `smtp.host.direct.down`: a destination that cannot be used is left alone for `relay-retry`, while others are served. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::a_destination_that_fails_is_left_alone_and_others_are_not` |
| [ok] | `smtp.host.direct.concurrent`: a slow destination holds up no other, gets one connection at a time, and does not delay a stop. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::a_server_that_says_nothing_does_not_hold_up_other_domains` |
| [ok] | `smtp.host.direct.silent`: several destinations that say nothing do not stop mail to the others, though each is waited for as long as the standard asks. | RFC 5321 §4.5.3.2, §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::four_silent_destinations_do_not_stop_all_other_mail` |
| [ok] | `smtp.host.direct.held`: a destination is held only while it is sent to, so a message for a silent domain and another does not keep later mail from the other. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/tests/direct.rs::a_silent_domain_of_a_message_does_not_keep_later_mail_from_its_other_domain` |
| [ok] | `smtp.host.direct.share.account`: at most 8 of the 32 sessions work for one account. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/src/schedule.rs::one_account_has_only_some_of_the_sessions` |
| [ok] | `smtp.host.direct.share.slow`: report mail and destinations that have just been slow to fail share 8 of the sessions. | RFC 5321 §4.5.4.1 | `crates/smtpkit-server/src/schedule.rs::reports_and_slow_destinations_share_a_few_sessions` |
| [ok] | `smtp.host.relay.timeouts`: each reply is waited for as long as the standard's minimum for its command: 5 minutes, 2 for `DATA`, 10 after the content. | RFC 5321 §4.5.3.2 | `crates/smtpkit-server/src/relay.rs::each_reply_is_given_the_time_the_standard_asks_for` |
| [ok] | `smtp.host.direct.loop`: an `MX` naming this host ends the list: nothing it is preferred to is tried, and with nothing left the message has looped (`5.4.6`). | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::an_exchanger_that_is_this_host_by_name_ends_the_list` |
| [ok] | `smtp.host.direct.loop.address`: so does an exchanger at an address this host is known by. | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::what_is_preferred_no_more_than_this_host_is_never_tried` |
| [ok] | `smtp.host.direct.loop.greeting`: so does a server that greets with this host's name. | RFC 5321 §6.3 | `crates/smtpkit-server/tests/direct.rs::a_server_that_greets_with_this_hosts_name_is_this_host` |
| [ok] | `smtp.host.direct.loop.greeting.tls`: where TLS is demanded, the greeting being read in clear, one with this host's name makes the message wait and never fails it. | RFC 5321 §6.3; RFC 8461 §5 | `crates/smtpkit-server/tests/mtasts.rs::a_greeting_with_this_hosts_name_ends_nothing_that_an_enforced_policy_protects` |
| [ok] | `smtp.host.direct.public`: no address that is not public is connected to unless `direct-private on`. | RFC 6890; docs/config.md | `crates/smtpkit-server/tests/direct.rs::an_address_that_is_not_public_is_not_connected_to` |
| [ok] | `smtp.host.direct.bounds`: one attempt connects to at most eight addresses, however many records a domain publishes. | RFC 5321 §5.1 | `crates/smtpkit-server/tests/direct.rs::an_attempt_connects_to_no_more_than_eight_addresses` |
| [ok] | `smtp.host.direct.tls`: TLS is opportunistic: a failed handshake is followed by one attempt in clear. | RFC 3207 §4.1; RFC 7435 §3 | `crates/smtpkit-server/tests/direct.rs::a_failed_handshake_gives_way_to_one_attempt_in_clear` |
| [ok] | `smtp.host.direct.requiretls`: a message that requires TLS goes to an exchanger with a verified certificate and the extension. | RFC 8689 §4.2.1 | `crates/smtpkit-server/tests/direct.rs::a_message_that_requires_tls_goes_to_a_verified_exchanger` |
| [ok] | `smtp.host.direct.requiretls.certificate`: one whose certificate does not verify is sent nothing, and the message is reported. | RFC 8689 §4.2.1 | `crates/smtpkit-server/tests/direct.rs::a_message_that_requires_tls_is_given_up_when_the_certificate_does_not_verify` |
| [ok] | `smtp.host.direct.requiretls.extension`: nor is one that offers no TLS or no `REQUIRETLS`, in clear least of all. | RFC 8689 §4.2.1 | `crates/smtpkit-server/tests/direct.rs::an_exchanger_without_requiretls_is_not_sent_a_message_that_requires_it` |
| [ok] | `smtp.host.direct.requiretls.mx`: an `MX` answer that cannot be validated is not followed by a message that requires TLS. | RFC 8689 §4.2.1 | `crates/smtpkit-server/tests/direct.rs::a_message_that_requires_tls_does_not_follow_an_unvalidated_mx` |

## M3 sending client

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.client.transaction`: one transaction from greeting to `QUIT`, reporting accepted and refused recipients. | RFC 5321 §3.3, D.1 | `crates/smtpkit/tests/client.rs::rfc5321_d1_as_client` |
| [ok] | `smtp.client.loopback`: client and server complete a transaction with `STARTTLS` at any chunk size. | RFC 5321 §3.3; RFC 3207 §4 | `crates/smtpkit/tests/client.rs::client_and_server_agree_at_any_chunk_size` |
| [ok] | `smtp.client.all_refused`: no `DATA` is sent when every recipient is refused. | RFC 5321 §3.3 | `crates/smtpkit/tests/client.rs::all_refused_sends_no_data` |
| [ok] | `smtp.client.starttls`: required TLS is never skipped, and what was said in clear is forgotten. | RFC 3207 §4, §4.2, §6 | `crates/smtpkit/tests/client.rs::starttls_is_required_and_forgets` |
| [ok] | `smtp.client.starttls_injection`: plaintext after the 220 to `STARTTLS` ends the session. | RFC 3207 §6 | `crates/smtpkit/tests/client.rs::starttls_plaintext_injection_is_refused_by_the_client` |
| [ok] | `smtp.client.requirements`: `SMTPUTF8`, `8BITMIME` and `SIZE` are checked before `MAIL`, `HELO` is the fallback, and content with bare CR or LF is never sent. | RFC 6531 §3.2; RFC 6152 §2; RFC 1870 §6; RFC 5321 §4.1.1.4 | `crates/smtpkit/tests/client.rs::client_requirements_and_fallback` |
| [ok] | `smtp.client.refusals`: a refusal or a 421 at any stage ends the transaction with that stage and reply. | RFC 5321 §4.3.2 | `crates/smtpkit/tests/client.rs::server_refusals_end_the_transaction` |
| [ok] | `smtp.client.auth`: `AUTH` with any `mxkit::sasl` mechanism, only inside TLS by default, and nothing is sent when it fails. | RFC 4954 §4 | `crates/smtpkit/tests/client.rs::authenticates_before_mail_inside_tls_only` |
| [ok] | `smtp.client.pipelining`: commands are grouped when offered, within a window, every reply checked. | RFC 2920 §3.1 | `crates/smtpkit/tests/client.rs::commands_are_grouped_and_every_reply_is_checked` |
| [ok] | `smtp.client.submit`: `submit` sends one message and envelope through a submission service, `AUTH` after `STARTTLS`, without the caller writing the loop; its login, users and authorities files may start with a byte order mark, and a bundle may have text between certificates. | RFC 8314 §3.3; RFC 4954 §4; RFC 7468 §5.2 | `crates/smtpkit-server/tests/send.rs::a_message_is_submitted_after_starttls` |
| [ok] | `smtp.client.submit.implicit`: it submits over implicit TLS too. | RFC 8314 §3.3 | `crates/smtpkit-server/tests/send.rs::a_message_is_submitted_over_implicit_tls` |
| [ok] | `smtp.client.submit.verified`: a certificate with no path to a trusted authority, for another name, or (unless switched off) of unknown revocation status is sent nothing; chain and name cannot be switched off. | RFC 7817 §3; RFC 8314 §3.3 | `crates/smtpkit-server/tests/send.rs::a_certificate_that_does_not_verify_is_sent_nothing` |
| [ok] | `smtp.client.submit.clear`: without `STARTTLS` nothing is sent, the password least of all. | RFC 3207 §6; RFC 4954 §4 | `crates/smtpkit-server/tests/send.rs::a_server_without_starttls_is_never_given_the_password` |
| [ok] | `smtp.client.submit.partial`: refused recipients are named, and every one refused is an error. | RFC 5321 §3.3 | `crates/smtpkit-server/tests/send.rs::a_refused_recipient_is_told_of` |
| [ok] | `smtp.client.submit.unconfirmed`: a session lost after the message and before its reply is told apart from one where nothing was sent. | RFC 5321 §6.1 | `crates/smtpkit-server/tests/send.rs::a_reply_lost_after_the_message_is_said_to_be_unconfirmed` |
| [ok] | `smtp.client.submit.early`: bare line ends, a bad address and no recipient are refused before anything is connected to. | RFC 5321 §2.3.8, §4.1.1.4 | `crates/smtpkit-server/tests/send.rs::what_may_not_be_sent_is_refused_before_connecting` |
| [ok] | `smtp.client.submit.secret`: the login is in no `Debug` output and no error. | `AGENTS.md` invariant 7 | `crates/smtpkit-server/tests/send.rs::the_login_is_in_no_debug_output` |
| [ok] | `smtp.host.send`: `smtpkit-server send` sends a message from a file or standard input, takes the password from a file or standard input and from no argument, and exits 2 when only some recipients got it. | docs/quickstart.md | `crates/smtpkit-server/tests/send.rs::the_send_command_submits_a_file_of_plain_lines` |
| [ok] | `smtp.host.send.compose`: `send` writes a message from `--subject`, `--text`, `--html`, `--attach` and a display name for `From`; `To`, `Cc` and `Bcc` are the envelope and `Bcc` is written nowhere. | RFC 5322 §3.6.3; RFC 2046 §5.1.3 | `crates/smtpkit-server/tests/send.rs::the_send_command_writes_the_message_itself` |
| [ok] | `smtp.host.send.compose.unique`: each written message has the date, a `Message-ID` and boundaries from the system clock and random source; an attachment's type is from a fixed table of extensions. | RFC 5322 §3.6.1, §3.6.4; RFC 2046 §4.5.1 | `crates/smtpkit-server/tests/send.rs::a_written_message_has_a_date_and_an_identifier_and_boundaries_of_its_own` |
| [ok] | `smtp.host.send.compose.refused`: a message file and the composing options together, and a value with a line break or an address that is not one bare mailbox, are refused without being quoted back. | `AGENTS.md` invariants 5, 7 | `crates/smtpkit-server/tests/send.rs::the_two_forms_are_not_mixed_and_nothing_is_injected` |
| [ok] | `smtp.host.send.compose.bounded`: the text, HTML and attached files are together at most 64 MiB, and no more than that is read. | `AGENTS.md` invariant 4 | `crates/smtpkit-server/tests/send.rs::what_is_read_for_a_message_is_bounded` |
| [ok] | `smtp.host.send.compose.size`: a message over the `SIZE` the server states is not sent to it. | RFC 1870 §6 | `crates/smtpkit-server/tests/send.rs::a_message_over_the_servers_size_is_not_sent` |
| [ok] | `smtp.host.send.dry_run`: `--dry-run` writes the message to standard output, reads no login and connects to nothing. | docs/quickstart.md | `crates/smtpkit-server/tests/send.rs::a_dry_run_writes_the_message_and_connects_to_nothing` |

## M4 further extensions

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.ext.dsn`: `RET`, `ENVID`, `NOTIFY` and `ORCPT` are parsed, stored and sent, offered to submitters only; the reports they ask for go to the submitter's own mailbox. | RFC 3461 §4, §5.2, §6 | `crates/smtpkit-server/tests/relay.rs::delivery_status_requests_are_stored_and_sent_on` |
| [ok] | `smtp.ext.chunking`: `CHUNKING` and `BINARYMIME`: `BDAT` in both directions. The hosted server offers `BINARYMIME` only where `binarymime on` says so, and converts nothing for a next hop without it. | RFC 3030 §2, §3 | `crates/smtpkit-server/tests/relay.rs::binary_mail_travels_by_bdat_octet_for_octet` |
| [ok] | `smtp.ext.requiretls`: the `REQUIRETLS` parameter is offered inside TLS, carried with the message and honoured when sending: to the smarthost only if it offers the extension, else the message is reported and not sent. A `TLS-Required: No` header field changes nothing here (`docs/config.md`). | RFC 8689 §2, §4, §5 | `crates/smtpkit-server/tests/relay.rs::a_requiretls_message_goes_only_to_a_server_that_offers_it` |
| [ok] | `smtp.ext.lmtp`: LMTP: `LHLO` and one reply per accepted recipient after the data, in the server and the client; the hosted server takes it on loopback and stores each recipient's copy on its own. | RFC 2033 §4, §5 | `crates/smtpkit/tests/server.rs::lmtp_greets_with_lhlo_and_answers_each_recipient` |

## M5 webmail (optional)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `smtp.web.store-contract`: the layout of the delivery store is a written contract that `../mxweb` reads without linking to these crates. | PLAN.md, Web interface | `crates/smtpkit-server/tests/store.rs::a_reader_following_the_document_finds_the_message` |

## M6 sender authentication and reporting

Asked for by the owner on 2026-12-12. SPF (`smtpkit::spf`), DKIM with RSA (`smtpkit::dkim`) and DMARC
(`smtpkit::dmarc`) are built as libraries with no I/O, asking their DNS questions through `smtpkit::lookup`;
`smtpkit-resolver` answers them with `dnskit`. ARC validation and sealing are in `smtpkit::dkim` (`arc`); no chain
made by another implementation has been tried against either. The server runs the checks on arriving mail when a
`resolver` is configured (`docs/config.md`). Status of each RFC was read with `rfc_info`; for an open row a section
number is where to start reading, and the text and errata are to be read before it is built. The libraries for MTA-STS,
TLS reports, DMARC aggregate reports and reading feedback reports are built; the server's use of each has its own row.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `mail.results`: on a host with resolvers, the outcome of each check on arriving mail is written as `Authentication-Results`, and incoming fields that claim this host's name are removed. | RFC 8601 §2, §4, §5 | `crates/smtpkit-server/tests/checks.rs::arriving_mail_is_checked_and_the_results_stand_above_the_trace_field` |
| [ok] | `mail.iprev`: the peer address is checked against its reverse and forward names, at most ten of them, and the result recorded. | RFC 8601 §2.7.3, §3 | `crates/smtpkit-server/src/checks.rs::mail_iprev` |
| [ok] | `mail.resolver`: DNS questions go to configured resolvers over UDP, then TCP when truncated; replies that do not match the query are ignored; nothing is DNSSEC validated here. | RFC 5452 §9; RFC 7766 §5 | `crates/smtpkit-resolver/tests/hostile.rs::wrong_id_is_ignored` |
| [ok] | `mail.resolver.failures`: a question that failed is not sent again for five seconds, doubling to five minutes, and no query goes to a server more than three times over one transport. | RFC 9520 §3.1, §3.2 | `crates/smtpkit-resolver/tests/hostile.rs::a_failure_is_remembered_and_shared_by_clones` |
| [ok] | `mail.resolver.special`: `.onion`, `.invalid`, `.local` and `localhost` names are answered here and never sent. | RFC 7686 §2; RFC 6761 §6.3, §6.4; RFC 6762 §3 | `crates/smtpkit-resolver/tests/hostile.rs::special_names_are_not_sent` |
| [ok] | `mail.resolver.ns`: the name servers of a name can be asked for, outside the `Lookup` trait; a name inside a zone has none, which is an answer. | RFC 1035 §3.3.11 | `crates/smtpkit-resolver/tests/answers.rs::name_servers_are_returned` |
| [ok] | `mail.resolver.mx`: the `MX` records can be asked for with their preferences, a null MX as preference 0 and `.`, through `RecordLookup`, beside the `Lookup` trait. | RFC 1035 §3.3.9; RFC 7505 §3 | `crates/smtpkit-resolver/tests/records.rs::mx_preferences_come_with_the_exchanges` |
| [ok] | `mail.resolver.soa`: the `SOA` record at a name can be asked for; a name that is not the top of a zone has none, and two are not read. | RFC 1035 §3.3.13; RFC 2181 §6.1 | `crates/smtpkit-resolver/tests/records.rs::the_soa_is_that_of_the_top_of_a_zone` |
| [ok] | `mail.resolver.caa`: the `CAA` records at a name, without climbing the tree; a set with a record that cannot be read is a failure, not a shorter set. | RFC 8659 §3, §4.1 | `crates/smtpkit-resolver/tests/records.rs::a_caa_record_that_cannot_be_read_spoils_the_set` |
| [ok] | `mail.spf`: SPF is evaluated for the `HELO` and `MAIL FROM` identities, within its lookup limits. | RFC 7208 §4, §5, §8 | `crates/smtpkit/tests/spf_rules.rs::ten_terms_that_query_are_the_limit_across_recursion` |
| [ok] | `mail.dkim.verify`: `rsa-sha256` signatures are verified; `rsa-sha1` and short RSA keys are refused. | RFC 6376 §6; RFC 8301 §3 | `crates/smtpkit/tests/dkim_vectors.rs::rfc_8463_both_signatures_verify` |
| [ok] | `mail.dkim.ed25519`: `ed25519-sha256` signatures are verified. | RFC 8463 §3, §4 | `crates/smtpkit/tests/dkim_vectors.rs::rfc_8463_both_signatures_verify` |
| [ok] | `mail.dkim.sign`: a message is signed with a given RSA key, and verifies in every canonicalization. | RFC 6376 §5; RFC 8301 §3 | `crates/smtpkit/tests/dkim_sign.rs::round_trips_in_every_canonicalization` |
| [ok] | `mail.dmarc`: the policy of the author domain is found by the DNS tree walk, identifier alignment applied to SPF and DKIM, and the published handling returned. | RFC 9989 §4.4, §4.10, §5.3 | `crates/smtpkit/tests/dmarc_tree_walk.rs::appendix_b_4_2_deep_example` |
| [ok] | `mail.host.checks`: SPF, DKIM and DMARC are checked on arriving mail and recorded; `p=reject` is honoured only where the settings ask for it. | RFC 9989 §5.3, §5.4 | `crates/smtpkit-server/tests/checks.rs::a_dmarc_failure_is_recorded_and_the_mail_kept_unless_the_settings_say_reject` |
| [ok] | `mail.host.sign`: what a submitter sends is signed with the key of its `From` domain, when `From` is their own address; the signature survives the smarthost. | RFC 6376 §5 | `crates/smtpkit-server/tests/relay.rs::mail_for_elsewhere_goes_through_the_smarthost_inside_tls` |
| [ok] | `mail.dmarc.aggregate.report`: evaluations are counted into the XML report of each Policy Domain, its destinations are checked, and it is compressed and composed as its message, with no I/O; the server collects, signs and sends (`mail.dmarc.aggregate`). | RFC 9990 §3, §4, appendix A | `crates/smtpkit/tests/dmarc_report_aggregate.rs::a_day_of_messages_becomes_the_report_of_one_domain` |
| [ok] | `mail.dmarc.aggregate`: aggregate reports are produced and sent to the addresses a domain publishes. A day is counted in memory; what goes elsewhere goes through the smarthost's queue, signed; only where `dmarc-report` asks for it. | RFC 9990 §3.5 | `crates/smtpkit-server/tests/reports.rs::what_arrives_is_reported_to_the_domains_that_ask` |
| [open] | `mail.dmarc.failure`: failure reports are produced, if the owner wants them at all: they carry message data. | RFC 9991; RFC 9989 §10.2 (text not read) | `crates/smtpkit/tests/roadmap_stubs.rs::mail_dmarc_failure` |
| [ok] | `mail.arc.verify`: an ARC chain is validated with no I/O, within 50 sets, a bounded header block and at most 100 key lookups. | RFC 8617 §4, §5.2 (experimental) | `crates/smtpkit/tests/dkim_arc.rs::a_change_to_any_earlier_field_breaks_a_seal` |
| [ok] | `mail.arc.seal`: the library adds an ARC set holding the caller's assessment and chain status; the server does not call it. | RFC 8617 §5.1 (experimental) | `crates/smtpkit/tests/dkim_arc.rs::what_is_sealed_validates_hop_after_hop` |
| [ok] | `mail.host.arc`: the ARC result of arriving mail is recorded in `Authentication-Results` where checks are configured, and changes nothing about what DMARC refuses. | RFC 8617 §6, §7.2.1 (experimental) | `crates/smtpkit-server/tests/checks.rs::an_arc_chain_is_recorded_and_does_not_override_dmarc` |
| [open] | `mail.host.arc.seal`: a message this host passes on is sealed with its assessment. It passes on submitted mail only: RFC 8617 §5 has an ARC Sealer seal what it sends onward and did not originate locally, and what an authenticated submitter hands in originates here and is not assessed, so nothing is sealed until received mail is sent on. | RFC 8617 §5, §5.1, §7.1 (experimental) | `crates/smtpkit/tests/roadmap_stubs.rs::mail_host_arc_seal` |
| [ok] | `mail.eai`: SPF, DKIM and DMARC use the right form of internationalized domain names: A-labels to look up and compare, the header's own form in a DKIM hash. U-labels are not validated against IDNA2008 (`docs/rfc-map.md`). | RFC 8616 §3 to §6 | `crates/smtpkit-server/src/checks.rs::mail_eai_is_checked_under_a_labels` |
| [ok] | `mail.mtasts.policy`: MTA-STS records and policy files are read, a cached policy is chosen, MX names are matched and what a failed check means is decided, with no I/O; the server fetches and applies them (`mail.mtasts`). | RFC 8461 §3, §4.1, §5 | `crates/smtpkit/tests/mtasts.rs::the_example_policy_and_its_matching` |
| [ok] | `mail.mtasts`: with `mta-sts on`, direct delivery fetches a recipient domain's policy over verified HTTPS, keeps it, and under `enforce` delivers only inside verified TLS. | RFC 8461 §3.3, §4.2, §5 | `crates/smtpkit-server/tests/mtasts.rs::an_enforced_policy_is_fetched_once_and_delivery_is_verified` |
| [ok] | `mail.mtasts.enforce.tls`: under `enforce` an exchanger without TLS gets nothing and the message waits. | RFC 8461 §5 | `crates/smtpkit-server/tests/mtasts.rs::an_enforced_policy_keeps_mail_from_an_exchanger_without_tls` |
| [ok] | `mail.mtasts.enforce.name`: nor does one the policy does not name. | RFC 8461 §4.1 | `crates/smtpkit-server/tests/mtasts.rs::an_enforced_policy_keeps_mail_from_an_exchanger_it_does_not_name` |
| [ok] | `mail.mtasts.enforce.certificate`: nor one whose certificate does not verify. | RFC 8461 §4.2 | `crates/smtpkit-server/tests/mtasts.rs::an_enforced_policy_keeps_mail_from_a_certificate_that_does_not_verify` |
| [ok] | `mail.mtasts.testing`: a `testing` policy holds nothing back. | RFC 8461 §5 | `crates/smtpkit-server/tests/mtasts.rs::a_testing_policy_holds_nothing_back` |
| [ok] | `mail.mtasts.redirect`: a redirect is not followed, and a policy that cannot be had leaves delivery as without one. | RFC 8461 §3.3 | `crates/smtpkit-server/tests/mtasts.rs::a_redirect_is_not_followed` |
| [ok] | `mail.mtasts.host`: a policy host that does not prove its name is not believed. | RFC 8461 §3.3 | `crates/smtpkit-server/tests/mtasts.rs::a_policy_from_a_host_with_another_name_is_not_believed` |
| [ok] | `mail.mtasts.revocation`: nor is one whose certificate fails the revocation setting. | RFC 8461 §3.3; RFC 5280 §6.3 | `crates/smtpkit-server/tests/mtasts.rs::a_policy_hosts_revocation_is_asked_about` |
| [ok] | `mail.mtasts.kept`: a kept policy applies after a restart when neither record nor policy can be had. | RFC 8461 §3.3, §5.1 | `crates/smtpkit-server/tests/mtasts.rs::a_kept_policy_applies_after_a_restart_when_it_can_no_longer_be_had` |
| [ok] | `mail.mtasts.requiretls`: a policy that names the exchanger lets a message that requires TLS follow the `MX` record. | RFC 8689 §4.2.1; RFC 8461 §4.1 | `crates/smtpkit-server/tests/mtasts.rs::a_policy_vouches_for_the_exchanger_of_a_message_that_requires_tls` |
| [ok] | `mail.mtasts.requiretls.name`: and one that does not name it ends such a message with `5.7.30`. | RFC 8689 §4.2.1 | `crates/smtpkit-server/tests/mtasts.rs::a_message_that_requires_tls_does_not_go_to_an_exchanger_the_policy_omits` |
| [ok] | `mail.mtasts.stale`: while the record announces a newer policy than the one kept, and it cannot be fetched, nothing is given up on because of the kept one, or of its absence. | RFC 8461 §5.1 | `crates/smtpkit-server/tests/mtasts.rs::a_stale_policy_fails_nothing_for_good_while_a_newer_one_is_announced` |
| [ok] | `mail.mtasts.room`: a policy that has expired or requires nothing makes room for a new one; an `enforce` policy in force never does. | RFC 8461 §3.3, §10 | `crates/smtpkit-server/src/sts.rs::an_enforced_policy_in_force_is_not_dropped_for_another_domains` |
| [ok] | `mail.mtasts.stranger`: a policy met while sending a DMARC report, whose destination a stranger publishes, is applied and not kept. | RFC 8461 §3.3; RFC 9990 | `crates/smtpkit-server/tests/mtasts.rs::the_policy_of_a_dmarc_report_destination_is_applied_and_not_kept` |
| [ok] | `mail.mtasts.settings`: `mta-sts` belongs to direct delivery. | docs/config.md | `crates/smtpkit-server/tests/mtasts.rs::mta_sts_belongs_to_direct_delivery` |
| [ok] | `mail.dane`: with `dane on`, an exchanger with validated `TLSA` records is authenticated by them; a `DANE-EE` record needs no authority and no name. | RFC 7672 §2.2, §3.1.1 | `crates/smtpkit-server/tests/dane.rs::a_matching_end_entity_record_authenticates_a_certificate_no_authority_here_vouches_for` |
| [ok] | `mail.dane.mismatch`: a certificate the records do not vouch for gets nothing, and the message waits. | RFC 7672 §2.2, §3.2 | `crates/smtpkit-server/tests/dane.rs::a_record_that_does_not_match_holds_the_message` |
| [ok] | `mail.dane.ta`: a `DANE-TA` record authenticates a chain that reaches the authority it names. | RFC 7672 §3.1.2 | `crates/smtpkit-server/tests/dane.rs::a_trust_anchor_record_authenticates_a_chain_that_reaches_it` |
| [ok] | `mail.dane.insecure`: answers the resolver does not say it validated are as none. | RFC 7672 §2.1.1, §2.2 | `crates/smtpkit-server/tests/dane.rs::answers_that_were_not_validated_are_as_none` |
| [ok] | `mail.dane.unusable`: records none of which is usable require TLS and authenticate nothing. | RFC 7672 §2.2, §3.1.3 | `crates/smtpkit-server/tests/dane.rs::records_of_usages_that_mean_nothing_here_require_tls_and_nothing_more` |
| [ok] | `mail.dane.crowded`: records that mean nothing are set aside before any are counted, so no number of them hides a usable one; a name with more than 32 usable records is not used. | RFC 7672 §2.2 | `crates/smtpkit-server/tests/dane.rs::a_usable_record_behind_many_unusable_ones_still_authenticates` |
| [ok] | `mail.dane.starttls`: a host with records is sent nothing in clear. | RFC 7672 §2.2 | `crates/smtpkit-server/tests/dane.rs::a_host_with_records_is_sent_nothing_without_tls` |
| [ok] | `mail.dane.lookup`: a `TLSA` question that fails leaves the exchanger unused. | RFC 7672 §2.1.2 | `crates/smtpkit-server/tests/dane.rs::a_tlsa_question_that_fails_leaves_the_exchanger_unused` |
| [ok] | `mail.dane.address`: an address question that fails leaves the exchanger unused, whatever the other family answered. | RFC 7672 §2.1.2, §2.2.2 | `crates/smtpkit-server/tests/dane.rs::an_address_question_that_fails_leaves_the_exchanger_unused` |
| [ok] | `mail.dane.cname`: records are looked for under the validated expansion of an exchanger's name. | RFC 7672 §2.2.2 | `crates/smtpkit-server/tests/dane.rs::records_under_a_validated_alias_apply` |
| [ok] | `mail.dane.requiretls`: a validated `MX` answer and matching records carry a message that requires TLS, with no policy. | RFC 8689 §2, §4.2.1 | `crates/smtpkit-server/tests/dane.rs::a_validated_mx_answer_and_a_matching_record_carry_a_message_that_requires_tls` |
| [ok] | `mail.dane.off`: without `dane on` no answer is taken for validated, whatever the resolver says. | RFC 7672 §2.1.3 | `crates/smtpkit-server/tests/dane.rs::without_dane_on_no_answer_is_taken_for_validated` |
| [ok] | `mail.dane.zone`: records in an answer that was not validated count for nothing, though the address answers were. | RFC 7672 §2.2 | `crates/smtpkit-server/tests/dane.rs::records_in_an_answer_that_was_not_validated_count_for_nothing` |
| [ok] | `mail.dane.trust`: `dane on` is taken only with every resolver on loopback. | RFC 7672 §2.1.3; RFC 4035 §4.9.3 | `crates/smtpkit-server/tests/dane.rs::dane_is_taken_only_from_a_resolver_on_this_host` |
| [ok] | `mail.tlsrpt.report`: the `_smtp._tls` record is read, sessions are counted into the JSON report, and the report is compressed and composed as its message, with no I/O; the server counts, signs and sends (`mail.tlsrpt`). | RFC 8460 §3, §4, §5 | `crates/smtpkit/tests/tlsrpt.rs::the_report_and_its_message` |
| [ok] | `mail.tlsrpt`: with `tls-report`, what each session of direct delivery came to is counted and, for a domain that asks, sent by mail through the queue, DKIM signed; the session that carries a report is not counted. | RFC 8460 §3, §5.3 | `crates/smtpkit-server/tests/tlsrpt.rs::a_session_is_reported_by_mail_signed_and_the_report_is_not` |
| [ok] | `mail.tlsrpt.starttls`: an exchanger that offers no TLS is reported. | RFC 8460 §4.3.1 | `crates/smtpkit-server/tests/tlsrpt.rs::a_server_without_starttls_is_reported` |
| [ok] | `mail.tlsrpt.bypass`: a report by mail is delivered whatever MTA-STS and DANE say of the destination. | RFC 8460 §3 | `crates/smtpkit-server/tests/tlsrpt.rs::a_report_by_mail_is_delivered_whatever_the_policy_says` |
| [ok] | `mail.tlsrpt.destination`: the daily cap for one destination counts its host, whatever port, path, fragment, case or trailing dot the URI is written with. | RFC 8460 §3 | `crates/smtpkit-server/src/tlsreport.rs::one_https_host_is_one_destination_however_the_uri_is_written` |
| [ok] | `mail.tlsrpt.sts`: an MTA-STS policy that cannot be had is reported. | RFC 8460 §4.3.2.2 | `crates/smtpkit-server/tests/tlsrpt.rs::a_policy_that_cannot_be_had_is_reported` |
| [ok] | `mail.tlsrpt.dane`: a session under `TLSA` records is reported under them. | RFC 8460 §4.2, §4.4 | `crates/smtpkit-server/tests/dane.rs::a_mismatch_is_reported_under_the_tlsa_policy` |
| [ok] | `mail.tlsrpt.https`: a report is posted to an `https` destination, compressed. | RFC 8460 §5.4 | `crates/smtpkit-server/tests/tlsrpt.rs::a_report_is_posted_to_an_https_destination` |
| [ok] | `mail.tlsrpt.https.verified`: and only to a host that proves its name. | docs/config.md | `crates/smtpkit-server/tests/tlsrpt.rs::a_report_host_that_does_not_prove_its_name_is_sent_nothing` |
| [ok] | `mail.tlsrpt.https.bounds`: of one record at most two `https` URIs are posted to. | RFC 8460 §3 | `crates/smtpkit-server/tests/tlsrpt.rs::a_report_is_posted_to_no_more_than_two_uris_of_a_record` |
| [ok] | `mail.tlsrpt.stop`: a stop waits for reports only as long as it was told (`tls-report-stop-wait`, 30 s), with shorter `POST`s, whatever the destinations do. | docs/config.md | `crates/smtpkit-server/tests/tlsrpt.rs::a_stop_does_not_wait_for_silent_report_hosts` |
| [ok] | `mail.tlsrpt.settings`: `tls-report` needs direct delivery and a DKIM key. | RFC 8460 §3 | `crates/smtpkit-server/tests/tlsrpt.rs::tls_report_belongs_to_direct_delivery_and_is_signed` |
| [ok] | `mail.feedback.parse`: a feedback report is read into its fields and the reported message or header section, with no I/O; a message that deviates from the format is refused. | RFC 5965 §2, §3, §4 | `crates/smtpkit/tests/feedback.rs::the_full_report_of_appendix_b` |
| [ok] | `mail.feedback`: abuse feedback reports about this host's mail are read: the host takes them in, checks who sent them and that the reported mail was its own. Who sent them is a passing DKIM signature of a listed reporter; its own is a sealed field on what was sent on; the outcome is a log line and nothing is done with it. | RFC 5965 §8.2; RFC 6650 §4.4 | `crates/smtpkit-server/tests/reports.rs::a_feedback_report_about_mail_sent_on_is_checked_and_said` |
| [ok] | `mail.unsubscribe`: bulk mail carries one-click `List-Unsubscribe`, signed with DKIM. Bulk mail is what a configured list address submits, one recipient a message; the HTTPS endpoint is the operator's. | RFC 8058 §3.1, §4; RFC 2369 §2, §3.2 | `crates/smtpkit-server/tests/reports.rs::list_mail_carries_a_signed_one_click_unsubscription_of_its_own` |

Not rows, because no RFC defines them here: DKIM2 (no draft of it is stored in `primarysource`; the datatracker was not
checked), BIMI and sender rewriting for forwarded mail (SRS).

## M7 accounts and sending from elsewhere

Written 2026-12-28: the owner wants to run the server away from the sending machine, with logins for its users, and the webmail (`../mxweb`) needs the same. The account model is `mxkit-host`'s. Smarthost sending with credentials from a file is built (`smtp.host.submission.relay`, `smtp.host.relay.auth`). None of these rows depends on how the webmail's open W6 and W7 are decided.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `smtp.host.submission.from`: a submitted message whose `From` is not an address of the authenticated account is refused, for a password login and a trusted local one alike. Today only the envelope sender is checked and a foreign `From` is left unsigned. | RFC 6409 §6.1 (the envelope); `../mxweb/docs/threat-model.md` requirement 4 | `crates/smtpkit-server/tests/roadmap_stubs.rs::a_from_of_another_account_is_refused` |
| [open] | `smtp.host.submission.sendas`: the envelope sender and `From` checks ask `mxkit-host` which addresses the account may send as, aliases included (`host.account.addresses`), so the server and a webmail cannot disagree. | RFC 6409 §6.1 | `crates/smtpkit-server/tests/roadmap_stubs.rs::an_alias_of_the_account_may_send` |
| [open] | `smtp.host.submission.local`: a local-only submission channel on which a named service is identified by the operating system's credentials of the connecting process, not a password, states which account it submits for, and is held to that account's sender rules, limits and signing. | `../mxweb/docs/architecture.md`, sending; D12 | `crates/smtpkit-server/tests/roadmap_stubs.rs::a_named_local_service_submits_for_an_account` |
| [open] | `smtp.host.accounts.reload`: a new mailbox, address, domain or app password, a revoked one and a disabled account take effect without a restart. | `../mxweb/PLAN.md`, waiting on other projects | `crates/smtpkit-server/tests/roadmap_stubs.rs::account_changes_apply_without_a_restart` |
| [open] | `smtp.host.tls.reload`: a renewed certificate and key are used for new connections without a restart, and a bad pair leaves the old one in use. | RFC 8314 §3.3 | `crates/smtpkit-server/tests/roadmap_stubs.rs::a_renewed_certificate_is_used_without_a_restart` |
| [open] | `smtp.host.sessions.revoke`: revoking a password or disabling an account ends that account's live submission sessions, not only its next login. | `../mxweb/docs/threat-model.md` requirement 22 | `crates/smtpkit-server/tests/roadmap_stubs.rs::revoking_ends_a_live_session` |
| [open] | `smtp.host.limits.auth`: failed logins are limited per account and per source address, across connections; a connection is not dropped before three failures. | RFC 4954 §9 | `crates/smtpkit-server/tests/roadmap_stubs.rs::failed_logins_are_limited_across_connections` |
| [ok] | `smtp.host.limits.send`: messages and recipients per account per period are limited in the server, so that a mail program is bound like a webmail; the refusal is temporary and a program can tell it from any other. | RFC 6409 §6.1; RFC 3463 §3.8 | `crates/smtpkit-server/tests/submission.rs::an_account_over_its_sending_limit_is_told_so` |
| [ok] | `smtp.host.limits.send.recipients`: the recipients of an account's messages are counted, and the one that would pass the limit is refused at `RCPT`. | RFC 3463 §3.8 | `crates/smtpkit-server/tests/submission.rs::recipients_are_counted_against_the_account` |
| [ok] | `smtp.host.limits.send.server`: all accounts together are held to a limit of messages and of recipients. | RFC 3463 §3.8 | `crates/smtpkit-server/tests/submission.rs::all_accounts_together_are_held_to_the_server_limit` |
| [ok] | `smtp.host.limits.send.data`: sessions at once cannot pass a limit together: the count is made when the message has arrived. | RFC 5321 §3.3 | `crates/smtpkit-server/tests/submission.rs::a_limit_met_between_mail_and_data_still_holds` |
| [ok] | `smtp.host.limits.send.refused`: a message that is not kept costs nothing. | RFC 5321 §6.1 | `crates/smtpkit-server/tests/submission.rs::a_message_that_is_not_taken_costs_nothing` |
| [open] | `smtp.host.events`: each login and failed login is recorded for its account with time, app password label, source address and outcome, and no secret. | AGENTS.md, no secret in a log | `crates/smtpkit-server/tests/roadmap_stubs.rs::logins_are_recorded_without_secrets` |
| [open] | `smtp.host.domain.shared`: a domain can be declared shared: mail from a user to an address of it with no mailbox here is sent on, not refused, so this server can serve some of a domain's users. | RFC 5321 §3.3 | `crates/smtpkit-server/tests/roadmap_stubs.rs::a_shared_domain_address_elsewhere_is_sent_on` |
| [open] | `smtp.host.deploy.example`: `docs/` holds a settings file and a service unit for a server reached over a private network, and a test loads the settings. | `docs/config.md` | `crates/smtpkit-server/tests/roadmap_stubs.rs::the_example_deployment_settings_load` |

## Open owner decisions

- **D12, the trusted local channel on Windows.** A Unix socket with peer credentials works on Linux. On Windows the
  nearest is a named pipe with an access list. Recommendation: build the Unix one first and refuse the setting on Windows.
- **D1, TLS for a server on the internet.** `STARTTLS` and implicit TLS are built. `tlskit`'s server engines had one
  hostile-input review on 2026-12-12; its fixes (denial of service before the handshake among them) are on
  `tlskit`'s `main`, pushed (`3247377`). No external audit, no timing analysis, no RSA blinding; `tlskit` still calls its servers test peers (its D3).
  Recommendation: use an ECDSA key, and treat TLS here as opportunistic transport
  encryption, not proof of anything.
- **D10, outbound mail (decided by the owner, 2026-12-13).** Both: a configured smarthost as before, or, with
  `direct on`, delivery to each domain's `MX` hosts. Neither happens unless configured.
- **D11, mechanisms.** `PLAIN` only. `LOGIN`, which some older mail programs insist on, has no RFC; `SCRAM-SHA-256` can
  use the same users file. Recommendation: add `SCRAM-SHA-256` when a client of yours wants it, `LOGIN` only if one
  cannot do `PLAIN`.
- **D2, the hosting crate (built 2026-12-12).** As recommended: a second crate here, `smtpkit-server` (std, library plus binary), so the
  protocol crate stays `no_std` without I/O.
- **D3, bare CR or LF.** Built: 421 and close. The alternative, reading to the end of data and answering 554, keeps
  the connection for a broken but honest sender and keeps a parser running on hostile input. Recommendation: keep
  the close.
- **D4, leniency for deployed clients.** Refused today: a space after `FROM:` or `TO:`, an underscore in the `EHLO`
  name. Both are common enough in the field that a hosted server may lose mail or users (not measured).
  Recommendation: stay strict until a real client is refused, then add one named switch.
- **D5, where MX, SPF, DKIM and DMARC go (built as recommended, 2026-12-13).** In libraries beside the protocol (modules of `smtpkit` behind features since 2027-01-01):
  `smtpkit::spf`, `smtpkit::dkim`, `smtpkit::dmarc`, `smtpkit::lookup` and `smtpkit-resolver`. The hosted server runs
  them when a `resolver` is configured, and records by default; `dmarc reject` is your choice to make, RFC 9989 §5.4
  saying not to reject on `p=reject` alone. MX lookup for sending is in `smtpkit-server` (D10).
- **D6, the web interface (decided by the owner, 2026-12-12).** A webmail in Python served through `rustgi`, a sibling
  project (`../mxweb`), after the server path. No crate here depends on Python. No administration interface is planned.
- **D7, durability on Windows (built 2026-12-13, in safe `std`).** A directory is opened with
  `FILE_FLAG_BACKUP_SEMANTICS` and write access through `OpenOptionsExt` and flushed, and a renamed file is flushed
  again after the rename. Microsoft documents the second for metadata and does not list `FlushFileBuffers` among the
  calls a directory handle takes (`docs/store.md`), so Linux remains the better documented host. Nothing was tested
  by cutting power.
- **D8, limit defaults.** Per peer and hour: 100 messages, 200 MiB, 2000 commands; 10 connections at once; IPv6 peers
  grouped by /64. None was measured against real traffic. Recommendation: keep until there is traffic to measure.
- **D9, `command-timeout` below five minutes.** A smaller value is accepted and documented as going against RFC 5321
  section 4.5.3.2.7. Recommendation: keep; tests and private networks use it.
