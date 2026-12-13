//! One ignored stub per open roadmap row. Move each to the owning module's tests when the row is built.

// smtp.host.driver: built, see ROADMAP.md.

// smtp.host.tls: built, see ROADMAP.md.

// smtp.host.recipients: built, see ROADMAP.md.

// smtp.host.delivery: built, see ROADMAP.md.

// smtp.host.received: built, see ROADMAP.md.

// smtp.host.loops: built, see ROADMAP.md.

// smtp.host.limits: built, see ROADMAP.md.

// smtp.host.refuse: built, see ROADMAP.md.

#[test]
#[ignore = "smtp.host.bounce"]
fn host_bounce() {
    unimplemented!();
}

// smtp.host.auth: built, see ROADMAP.md.

// smtp.host.submission: built, see ROADMAP.md.

#[test]
#[ignore = "smtp.host.submission.headers"]
fn submission_header_domains() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.host.submission.relay"]
fn submission_relay() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.host.stream"]
fn host_stream() {
    unimplemented!();
}

// smtp.client.auth: built, see ROADMAP.md.

#[test]
#[ignore = "smtp.client.pipelining"]
fn client_pipelining() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.ext.dsn"]
fn ext_dsn() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.ext.chunking"]
fn ext_chunking() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.ext.requiretls"]
fn ext_requiretls() {
    unimplemented!();
}

#[test]
#[ignore = "smtp.ext.lmtp"]
fn ext_lmtp() {
    unimplemented!();
}

// smtp.web.store-contract: built, see ROADMAP.md.
