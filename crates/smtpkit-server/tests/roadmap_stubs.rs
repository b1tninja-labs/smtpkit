//! Obligations not yet built; `ROADMAP.md` names each.

// smtp.host.delivery.windows: built, see ROADMAP.md.

// smtp.host.received.utf8: built, see ROADMAP.md.

#[test]
#[ignore = "smtp.host.submission.from"]
fn a_from_of_another_account_is_refused() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.submission.sendas"]
fn an_alias_of_the_account_may_send() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.submission.local"]
fn a_named_local_service_submits_for_an_account() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.accounts.reload"]
fn account_changes_apply_without_a_restart() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.tls.reload"]
fn a_renewed_certificate_is_used_without_a_restart() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.sessions.revoke"]
fn revoking_ends_a_live_session() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.limits.auth"]
fn failed_logins_are_limited_across_connections() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.limits.send"]
fn an_account_over_its_sending_limit_is_told_so() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.events"]
fn logins_are_recorded_without_secrets() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.domain.shared"]
fn a_shared_domain_address_elsewhere_is_sent_on() {
    unimplemented!()
}

#[test]
#[ignore = "smtp.host.deploy.example"]
fn the_example_deployment_settings_load() {
    unimplemented!()
}
