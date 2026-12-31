# Phase 1 completion report

**Provisional format.** `docs/01` §5.10 requires this report "in the format
required by Document 3", which has never been committed to the repository
(`docs/09`, G1). This report follows the outline of `docs/09` §6.5, which was
derived from `docs/01` §5.8 and §5.9 (WP12 decision D1(a)). Its layout has to be
confirmed against Document 3.

Written on 2026-12-12, at WP12, on the branch `arena/92f5b127-shield-project`.
It describes the tree at the commit that introduced it. The CI result of that
commit was not in the document as committed: the run is dispatched after the
commit, and its result is reported to the owner (D7(a)). Section 10, added after
the run, records it. Section 11, added after the PKG-7 readiness rehearsals,
records their results.

## 1. Summary and status

CyberShield Phase 1 is implemented: registration and sign-in with server-side
sessions and four roles; organizations whose membership an operator manages;
assets with DNS TXT or HTTP file ownership verification; assessments that run a
fixed set of 40 safe configuration checks through one guarded outbound path;
findings with evidence, triage, and history; a dashboard; PDF reports in private
storage; an append-only audit log; and a Next.js console. WP12 added the
documentation, the runbook, and this report, and ran the acceptance suites.

| Area | State |
|---|---|
| Backend suite | 1,820 tests, all passed; 97 % statement coverage |
| Acceptance gates (8) | 800 tests in 33 files, all passed |
| Frontend suite | 270 tests in 34 files, all passed; lint, type check, build, and audit clean |
| Static checks and audits | ruff format, ruff check, mypy, `alembic check`, and two `pip-audit --strict` runs: all clean |
| Acceptance criteria of §5.9 | 14 met, with the evidence named in Section 4; criterion 14 is partly met because the retention command does not exist |
| Incomplete or unverified items | 25 at the WP12 commit, each with its reason (Section 6); Section 10 closes items 21, 22, and 25, so 22 remain open; item 26 was added by Section 11, so 23 remain open |
| Not run | the manual acceptance on an owner-controlled domain, the eight-step production-readiness test, the assessment of a public domain, the HTTP file verification end to end, the Playwright smoke test, a browser pass, and, in a production environment or on real data, a production start, a backup, a restore, and an organization purge (Section 9) |

**`main` does not contain this state.** `origin/main` is `8325ca4`, the merge of
pull request #6 of 2026-12-10, which contains WP0 to WP8. WP9 (`69a5083`), WP10
(`beaa13c`), WP11 (`4e0f069`), and WP12 (this commit) are on the feature branch
only. No pull request, merge, or deployment was made for them (D8(a)).

## 2. Scope and deliverables

### 2.1 Work packages

| Package (roadmap §5.1) | Project package | Commit | Record | State |
|---|---|---|---|---|
| WP0 to WP2 | the same | `ba7bbc2` | — | Complete |
| WP3 | the same | `c13d377` | — | Complete |
| WP4 | the same | `85f75d3` | — | Complete |
| WP5 | WP5-A | `3852353` | `docs/02` | Complete |
| WP6 | WP5-B | `3e2856a` | `docs/03` | Complete |
| WP7 | WP6 | `9bcec6d` | `docs/04` | Complete |
| WP8 | the same | `db7aaf7` | `docs/05` | Complete |
| WP9 | the same | `69a5083` | `docs/06` | Complete |
| WP10 | the same | `beaa13c` | `docs/07` | Complete |
| WP11 | the same | `4e0f069` | `docs/08` | Complete |
| WP12 | the same | this commit | `docs/09` | Complete |

The other commits on the branch are `0642b0b` (the initial commit), `b2b13ff`
(the operator command `users create`), `54e0240` (the console shell), `12b5617`,
`17c7fe3`, and `86689cb` (fixes), `781073c` (the record of the WP5-B isolated
end-to-end test), and the merges `a572534`, `2c5baaf`, `ee857b1`, `3cb1ef2`,
`9402cb5`, `e71043d`, and `8325ca4`.

### 2.2 Documentation deliverables of §5.10

| Deliverable | Path | State |
|---|---|---|
| README (setup and run) | `README.md` | Written at WP12 |
| Architecture | `docs/architecture.md` | Written at WP12 |
| Security (threat model and controls) | `docs/security.md` | Written at WP12 as a summary that refers to `docs/08` (D10(b)) |
| Rule catalog | `docs/rules.md` | Written at WP12; 40 rules, generated from the catalog |
| API | `docs/api.md` | Written at WP12; 46 routes, generated from the application |
| Runbook (operations and backups) | `docs/runbook.md` | Written at WP12 |
| Environment template | `.env.example` | Existed; WP12 added `DB_ECHO` and `TRUSTED_PROXY` as commented lines |
| Completion report | `docs/completion-report.md` | This document |

### 2.3 What WP12 changed

Added: `docs/09-wp12-documentation-runbook-and-acceptance.md`,
`docs/architecture.md`, `docs/security.md`, `docs/rules.md`, `docs/api.md`,
`docs/runbook.md`, and `docs/completion-report.md`.

Changed: `README.md` (its one line was replaced), `docs/01` (Section 8 only),
and `.env.example` (two commented lines).

Not touched: everything under `backend/app`, `backend/migrations`,
`backend/tests`, `frontend/src`, `frontend/package.json`,
`frontend/package-lock.json`, and `.github/workflows/ci.yml`. No route, schema,
migration, dependency, or behaviour changed (D3(d), D4(a), D5(a)).

## 3. Acceptance gates

### 3.1 How the gates were run

One command, from `backend/`, with the 33 files of the WP11 gate command
(`docs/08` §8.5):

```
./.venv/bin/pytest -q \
  tests/auth/test_email_outbox.py \
  tests/reports/test_report_storage.py \
  tests/assets/test_cross_tenant.py tests/dashboard/test_cross_tenant.py tests/findings/test_cross_tenant.py \
  tests/organizations/test_cross_tenant.py tests/reports/test_report_cross_tenant.py tests/scans/test_cross_tenant.py \
  tests/security/test_cross_tenant_completeness.py tests/security/test_route_inventory.py \
  tests/auth/test_permissions_dependency.py tests/core/test_permissions.py tests/assets/test_asset_permissions.py \
  tests/dashboard/test_dashboard_permissions.py tests/findings/test_finding_permissions.py \
  tests/organizations/test_organization_permissions.py tests/reports/test_report_permissions.py \
  tests/scans/test_scan_permissions.py \
  tests/scanner/test_dns_resolution.py tests/scanner/test_ip_pinning.py tests/scanner/test_tls_hostname.py \
  tests/scanner/test_response_limits.py tests/scanner/test_address_policy.py \
  tests/scanner/test_redirect_validation.py tests/scanner/test_scope_enforcement.py \
  tests/scanner/test_https_group.py tests/scanner/test_runner.py \
  tests/assets/test_probes.py tests/scans/test_scan_api.py tests/scans/test_scan_scope.py \
  tests/scanner/test_rules_catalog.py \
  tests/audit/test_audit_retention.py \
  tests/verification/test_challenge_lifecycle.py
```

Run on 2026-12-12 from 18:34:55 to 18:36:00 UTC. Output: `800 passed, 2 warnings
in 64.30s (0:01:04)`, exit status 0. The tests used the local services: a
`pgserver` PostgreSQL 16.2 and a `redislite` Redis 6.2.14 in a temporary
directory, because `CYBERSHIELD_TEST_ADMIN_URL` and `CYBERSHIELD_TEST_REDIS_URL`
were not set.

A pytest plugin outside the repository recorded one result per executed test.
It was loaded with `-p record_plugin` and wrote
`/tmp/wp12-scratch/gate_results.json`. The 800 records are 800 `passed`: no
failed, skipped, or errored test. The two
warnings are a Starlette deprecation warning about `httpx` with
`starlette.testclient`, and a `platformdirs` warning that `XDG_RUNTIME_DIR` is
not set.

### 3.2 Gate to file mapping

| Gate (§5.8) | File named in §5.8 | Files executed |
|---|---|---|
| Email outbox and token safety | `tests/auth/test_email_outbox.py` | the same file |
| PDF report storage | `tests/reports/test_report_storage.py` | the same file |
| Tenant authorization | the cross-tenant suite, the permission tests | 16 files (Gate 3) |
| Scanner security | `test_dns_resolution.py`, `test_ip_pinning.py`, `test_tls_hostname.py`, `test_response_limits.py`, the address corpus | the same four files and `test_address_policy.py` |
| Scope enforcement | `test_redirects.py`, `test_scope_enforcement.py` | `test_redirect_validation.py` (the roadmap's `test_redirects.py`), `test_scope_enforcement.py`, `test_https_group.py`, `test_runner.py`, `tests/assets/test_probes.py`, `tests/scans/test_scan_api.py`, `tests/scans/test_scan_scope.py` |
| Severity rules and evidence wording | `test_rule_catalog.py` | `test_rules_catalog.py` |
| Audit retention and the append-only log | `tests/audit/test_audit_retention.py` | the same file |
| Ownership verification | `tests/verification/test_challenge_lifecycle.py` | the same file |

The two file names the roadmap uses and the repository does not are
`test_redirects.py` and `test_rule_catalog.py` (WP11 decision D1; `docs/09`, G5).

### 3.3 Results by gate

Each gate lists its files with the number of tests that were executed and their
results, then every test function that ran. A function followed by `× n` is
parametrized and ran `n` times; each of those `n` cases is one of the executed
tests counted in the table.

#### Gate 1 — Email outbox and token safety

**18 tests, 18 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 0.8 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/auth/test_email_outbox.py` | 18 | 18 | 0 | 0 | 0 |

Executed tests:

- `tests/auth/test_email_outbox.py`
  - `test_verification_token_is_stored_only_as_a_hash`
  - `test_links_are_built_from_the_configured_base_url_never_the_host_header`
  - `test_verification_succeeds_once_and_is_audited`
  - `test_expired_unknown_and_malformed_tokens_are_refused_the_same_way`
  - `test_issuing_a_new_token_invalidates_the_previous_one`
  - `test_the_response_is_the_same_for_every_address` × 2
  - `test_a_delivery_failure_never_changes_the_answer`
  - `test_no_token_appears_in_any_log_record_or_response`
  - `test_a_log_record_that_does_contain_a_link_is_redacted`
  - `test_outbox_writes_one_private_file_per_message`
  - `test_outbox_repairs_the_permissions_of_an_existing_directory`
  - `test_outbox_latest_is_the_newest_file`
  - `test_production_refuses_the_outbox`
  - `test_smtp_mailer_sends_over_starttls_without_logging_the_body`
  - `test_cli_outbox_latest_prints_the_newest_link`
  - `test_cli_outbox_latest_is_refused_in_production`
  - `test_an_unverified_account_can_sign_in_but_the_flag_is_visible`

#### Gate 2 — PDF report storage

**48 tests, 48 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 2.1 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/reports/test_report_storage.py` | 48 | 48 | 0 | 0 | 0 |

Executed tests:

- `tests/reports/test_report_storage.py`
  - `test_a_key_is_two_canonical_uuids_and_a_pdf_suffix`
  - `test_no_key_outside_the_pattern_is_accepted` × 21
  - `test_a_key_that_is_not_a_string_is_refused`
  - `test_a_symlinked_directory_cannot_lead_out_of_the_root`
  - `test_a_stored_file_is_private_and_round_trips`
  - `test_an_existing_directory_is_turned_private_again`
  - `test_a_second_put_replaces_the_file_atomically`
  - `test_a_failed_write_leaves_the_earlier_file_and_no_temporary_file`
  - `test_a_put_survives_a_directory_that_disappears_underneath_it`
  - `test_a_put_fails_when_no_temporary_file_can_be_created`
  - `test_get_and_delete_of_a_missing_file`
  - `test_get_refuses_a_directory_that_was_put_in_the_files_place`
  - `test_delete_removes_the_file_and_the_empty_organization_directory`
  - `test_delete_keeps_a_directory_that_holds_a_temporary_file`
  - `test_the_configured_directory_is_outside_every_web_root_and_is_not_tracked`
  - `test_the_built_storage_is_the_local_one_in_the_configured_directory`
  - `test_the_purge_removes_report_files_before_the_rows`
  - `test_the_purge_stops_when_a_report_file_cannot_be_removed`
  - `test_deleting_an_asset_removes_its_report_rows_and_their_files`
  - `test_deleting_an_asset_leaves_the_reports_of_the_organizations_other_assets_alone`
  - `test_deleting_an_asset_leaves_another_organization_alone`
  - `test_the_deletion_names_the_organization_as_well_as_the_asset`
  - `test_row_level_security_hides_another_organizations_reports_from_the_deletion`
  - `test_a_report_whose_generation_has_not_ended_is_deleted_and_its_worker_writes_nothing`
  - `test_the_deletion_waits_for_a_worker_that_is_storing_the_file`
  - `test_the_asset_is_kept_when_a_report_file_cannot_be_removed`
  - `test_deleting_an_asset_needs_the_permission_and_keeps_the_reports`
  - `test_the_purge_still_removes_what_is_left_after_an_asset_was_deleted`

#### Gate 3 — Tenant authorization

**216 tests, 216 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 24.5 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/assets/test_cross_tenant.py` | 10 | 10 | 0 | 0 | 0 |
| `tests/dashboard/test_cross_tenant.py` | 6 | 6 | 0 | 0 | 0 |
| `tests/findings/test_cross_tenant.py` | 8 | 8 | 0 | 0 | 0 |
| `tests/organizations/test_cross_tenant.py` | 3 | 3 | 0 | 0 | 0 |
| `tests/reports/test_report_cross_tenant.py` | 7 | 7 | 0 | 0 | 0 |
| `tests/scans/test_cross_tenant.py` | 8 | 8 | 0 | 0 | 0 |
| `tests/security/test_cross_tenant_completeness.py` | 5 | 5 | 0 | 0 | 0 |
| `tests/security/test_route_inventory.py` | 3 | 3 | 0 | 0 | 0 |
| `tests/auth/test_permissions_dependency.py` | 115 | 115 | 0 | 0 | 0 |
| `tests/core/test_permissions.py` | 7 | 7 | 0 | 0 | 0 |
| `tests/assets/test_asset_permissions.py` | 7 | 7 | 0 | 0 | 0 |
| `tests/dashboard/test_dashboard_permissions.py` | 8 | 8 | 0 | 0 | 0 |
| `tests/findings/test_finding_permissions.py` | 7 | 7 | 0 | 0 | 0 |
| `tests/organizations/test_organization_permissions.py` | 7 | 7 | 0 | 0 | 0 |
| `tests/reports/test_report_permissions.py` | 9 | 9 | 0 | 0 | 0 |
| `tests/scans/test_scan_permissions.py` | 6 | 6 | 0 | 0 | 0 |

Executed tests:

- `tests/assets/test_cross_tenant.py`
  - `test_every_asset_endpoint_hides_another_organizations_asset` × 4
  - `test_listing_returns_only_the_callers_assets`
  - `test_a_challenge_id_from_another_organization_is_not_found`
  - `test_the_same_hostname_is_two_assets_in_two_organizations`
  - `test_row_level_security_hides_the_other_organizations_rows`
  - `test_no_asset_route_takes_an_organization_id`
  - `test_a_user_removed_from_the_organization_loses_the_assets`
- `tests/dashboard/test_cross_tenant.py`
  - `test_every_dashboard_endpoint_hides_another_organizations_data` × 4
  - `test_row_level_security_hides_the_other_organizations_rows_from_the_application_role`
  - `test_no_dashboard_route_takes_an_organization_id_or_a_resource_id`
- `tests/findings/test_cross_tenant.py`
  - `test_every_findings_endpoint_hides_another_organizations_data` × 4
  - `test_the_listing_and_the_summary_show_only_the_callers_organization`
  - `test_a_finding_of_another_organizations_deleted_asset_is_not_found`
  - `test_row_level_security_hides_the_other_organizations_rows_from_the_application_role`
  - `test_no_findings_route_takes_an_organization_id`
- `tests/organizations/test_cross_tenant.py`
  - `test_every_organization_endpoint_returns_only_the_callers_organization`
  - `test_no_organization_route_takes_an_organization_id`
  - `test_row_level_security_hides_the_other_organization`
- `tests/reports/test_report_cross_tenant.py`
  - `test_no_report_of_another_organization_is_ever_returned` × 4
  - `test_row_level_security_hides_the_other_organizations_reports_from_the_application_role`
  - `test_the_worker_role_sees_one_organization_only`
  - `test_no_report_route_takes_an_organization_id`
- `tests/scans/test_cross_tenant.py`
  - `test_every_scan_endpoint_hides_another_organizations_scan` × 4
  - `test_listing_returns_only_the_callers_scans`
  - `test_row_level_security_hides_the_other_organizations_rows_from_the_application_role`
  - `test_the_stale_scan_lookup_returns_identifiers_across_organizations_and_nothing_else`
  - `test_no_scan_route_takes_an_organization_id`
- `tests/security/test_cross_tenant_completeness.py`
  - `test_a_scan_cannot_be_created_for_another_organizations_asset` × 4
  - `test_every_organization_scoped_route_has_a_cross_tenant_case`
- `tests/security/test_route_inventory.py`
  - `test_every_api_route_is_public_or_declares_exactly_one_action`
  - `test_the_openapi_document_states_the_minimum_role_of_every_protected_route`
  - `test_no_api_route_adds_changes_or_removes_a_member`
- `tests/auth/test_permissions_dependency.py`
  - `test_every_action_is_allowed_exactly_for_the_roles_the_matrix_names` × 108
  - `test_an_action_removed_from_the_matrix_is_denied_for_every_role`
  - `test_protected_refuses_to_define_a_route_for_an_action_outside_the_matrix`
  - `test_protected_declares_the_action_and_documents_the_minimum_role`
  - `test_a_route_without_the_dependency_declares_no_action`
  - `test_require_returns_a_dependency_carrying_the_action`
  - `test_csrf_flag_adds_the_csrf_dependency`
  - `test_a_safe_method_is_not_checked_for_csrf`
- `tests/core/test_permissions.py`
  - `test_every_action_has_a_minimum_role`
  - `test_roles_are_ordered`
  - `test_permissions_are_cumulative`
  - `test_expected_minimum_roles`
  - `test_allows_matches_the_matrix`
  - `test_an_action_outside_the_matrix_is_denied_for_every_role`
  - `test_public_routes_are_the_documented_nine`
- `tests/assets/test_asset_permissions.py`
  - `test_every_asset_endpoint_follows_the_matrix` × 4
  - `test_a_denied_update_or_delete_leaves_the_asset_unchanged` × 2
  - `test_a_viewer_cannot_issue_a_challenge_or_verify`
- `tests/dashboard/test_dashboard_permissions.py`
  - `test_the_minimum_role_of_the_dashboard_is_the_viewer`
  - `test_every_dashboard_endpoint_follows_the_matrix` × 4
  - `test_a_viewer_reads_every_dashboard_endpoint`
  - `test_an_unauthenticated_caller_is_refused_everywhere`
  - `test_every_route_declares_its_action_and_no_dashboard_route_requires_csrf`
- `tests/findings/test_finding_permissions.py`
  - `test_every_findings_endpoint_follows_the_matrix` × 4
  - `test_a_viewer_reads_everything_but_cannot_triage`
  - `test_an_unauthenticated_caller_is_refused_everywhere`
  - `test_every_route_declares_its_action_and_the_triage_route_requires_csrf`
- `tests/organizations/test_organization_permissions.py`
  - `test_every_organization_endpoint_follows_the_matrix` × 4
  - `test_a_denied_update_leaves_the_organization_unchanged` × 3
- `tests/reports/test_report_permissions.py`
  - `test_the_minimum_roles_are_the_viewer_and_the_analyst`
  - `test_every_report_route_follows_the_matrix` × 4
  - `test_a_viewer_lists_reads_and_downloads_but_cannot_request`
  - `test_an_analyst_requests_a_report_and_everyone_can_download_it`
  - `test_an_unauthenticated_caller_is_refused_everywhere`
  - `test_every_route_declares_its_action_and_only_the_request_requires_csrf`
- `tests/scans/test_scan_permissions.py`
  - `test_every_scan_endpoint_follows_the_matrix` × 4
  - `test_a_viewer_reads_scans_but_cannot_start_or_cancel_one`
  - `test_an_unauthenticated_caller_is_refused_everywhere`

#### Gate 4 — Scanner security

**199 tests, 199 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 1.2 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/scanner/test_dns_resolution.py` | 18 | 18 | 0 | 0 | 0 |
| `tests/scanner/test_ip_pinning.py` | 26 | 26 | 0 | 0 | 0 |
| `tests/scanner/test_tls_hostname.py` | 8 | 8 | 0 | 0 | 0 |
| `tests/scanner/test_response_limits.py` | 25 | 25 | 0 | 0 | 0 |
| `tests/scanner/test_address_policy.py` | 122 | 122 | 0 | 0 | 0 |

Executed tests:

- `tests/scanner/test_dns_resolution.py`
  - `test_every_a_and_aaaa_record_is_returned`
  - `test_a_name_with_only_ipv4_addresses_is_complete`
  - `test_a_partial_answer_is_never_returned`
  - `test_a_name_that_does_not_exist_is_nxdomain`
  - `test_a_name_without_addresses_is_no_answer`
  - `test_a_resolver_failure_is_reported_as_such` × 2
  - `test_a_missing_resolver_configuration_is_a_resolver_error`
  - `test_records_of_a_name_or_type_that_does_not_exist_are_an_empty_list`
  - `test_a_txt_value_split_across_strings_is_joined`
  - `test_caa_dnskey_and_soa_records_are_formatted`
  - `test_a_record_lookup_timeout_is_reported`
  - `test_every_lookup_is_counted`
  - `test_addresses_are_resolved_once_per_hostname`
  - `test_a_cached_answer_is_a_copy`
  - `test_record_lookups_are_not_cached`
  - `test_every_lookup_is_counted_against_the_budget`
  - `test_the_budget_stops_further_lookups`
- `tests/scanner/test_ip_pinning.py`
  - `test_the_socket_goes_to_the_validated_address_while_the_request_carries_the_hostname`
  - `test_dns_rebinding_cannot_move_the_connection`
  - `test_every_fetch_revalidates_the_answer`
  - `test_a_private_answer_is_never_connected_to` × 7
  - `test_one_private_answer_among_public_ones_denies_the_host`
  - `test_a_metadata_hostname_is_never_connected_to`
  - `test_a_name_that_does_not_resolve_is_never_connected_to`
  - `test_proxy_environment_variables_are_ignored`
  - `test_no_cookie_is_stored_or_sent`
  - `test_only_a_plain_get_without_credentials_is_sent`
  - `test_the_first_url_must_be_inside_the_approved_scope`
  - `test_a_non_default_port_is_refused`
  - `test_a_url_that_is_not_a_public_hostname_is_refused` × 4
  - `test_the_request_budget_is_counted_per_hostname`
  - `test_the_default_client_trusts_only_the_system_store`
  - `test_the_production_connect_opens_a_tcp_connection_to_the_given_address`
  - `test_a_tls_server_that_is_not_the_default_fixture_is_also_reachable`
- `tests/scanner/test_tls_hostname.py`
  - `test_a_valid_certificate_for_the_hostname_is_accepted`
  - `test_a_certificate_for_another_name_is_a_hostname_mismatch`
  - `test_an_expired_certificate_is_refused`
  - `test_a_self_signed_certificate_is_refused`
  - `test_a_certificate_from_an_unknown_authority_is_refused`
  - `test_an_ip_only_subject_alternative_name_does_not_match_a_hostname`
  - `test_a_wildcard_matches_one_label_only`
  - `test_the_server_observes_the_hostname_as_sni_on_every_handshake`
- `tests/scanner/test_response_limits.py`
  - `test_a_body_at_the_cap_is_kept_whole`
  - `test_a_body_over_the_cap_is_truncated`
  - `test_the_default_cap_is_256_kib`
  - `test_a_chunked_body_is_capped`
  - `test_a_body_without_a_content_length_is_capped`
  - `test_a_gzip_body_is_decoded_and_capped_after_decompression`
  - `test_a_small_gzip_body_is_decoded_whole`
  - `test_an_encoding_the_scanner_does_not_decode_leaves_the_body_unavailable`
  - `test_a_header_block_over_the_cap_is_refused`
  - `test_a_header_block_under_the_cap_is_accepted`
  - `test_the_header_cap_is_configurable`
  - `test_five_redirects_are_followed`
  - `test_a_sixth_redirect_is_refused`
  - `test_a_response_that_never_arrives_hits_the_fetch_deadline`
  - `test_a_slow_body_hits_the_read_timeout`
  - `test_a_slow_connection_hits_the_connect_timeout`
  - `test_an_expired_deadline_stops_the_fetch_before_connecting`
  - `test_a_body_that_arrives_after_the_fetch_deadline_is_abandoned`
  - `test_a_transport_tls_error_is_reported_as_such`
  - `test_a_refused_connection_is_reported_as_such`
  - `test_a_response_that_is_not_http_is_a_protocol_error`
  - `test_decode_body_returns_an_unencoded_body_unchanged`
  - `test_decode_body_handles_gzip_and_both_deflate_forms`
  - `test_decode_body_caps_the_decoded_size`
  - `test_decode_body_reports_an_encoding_or_a_stream_it_cannot_decode`
- `tests/scanner/test_address_policy.py`
  - `test_public_addresses_are_allowed` × 12
  - `test_non_public_addresses_are_denied` × 42
  - `test_an_unreadable_address_is_denied` × 6
  - `test_loopback_is_allowed_only_by_the_test_policy`
  - `test_metadata_hostnames_are_denied` × 6
  - `test_metadata_hostnames_are_denied_in_any_case` × 3
  - `test_one_denied_address_denies_the_whole_hostname`
  - `test_a_hostname_without_addresses_is_denied`
  - `test_the_address_to_connect_to_is_an_ipv4_address_when_there_is_one`
  - `test_the_production_policy_has_no_switch_for_private_ranges`
  - `test_a_hostname_is_lower_cased_and_idna_encoded`
  - `test_a_name_that_is_not_a_hostname_is_refused` × 21
  - `test_a_label_that_fails_the_second_validation_is_refused`
  - `test_an_ip_literal_is_refused_as_such`
  - `test_a_url_is_normalized`
  - `test_a_non_default_port_is_kept_in_the_authority`
  - `test_a_url_outside_the_policy_is_refused` × 22

#### Gate 5 — Scope enforcement

**240 tests, 240 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 6.6 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/scanner/test_redirect_validation.py` | 37 | 37 | 0 | 0 | 0 |
| `tests/scanner/test_scope_enforcement.py` | 4 | 4 | 0 | 0 | 0 |
| `tests/scanner/test_https_group.py` | 20 | 20 | 0 | 0 | 0 |
| `tests/scanner/test_runner.py` | 35 | 35 | 0 | 0 | 0 |
| `tests/assets/test_probes.py` | 114 | 114 | 0 | 0 | 0 |
| `tests/scans/test_scan_api.py` | 19 | 19 | 0 | 0 | 0 |
| `tests/scans/test_scan_scope.py` | 11 | 11 | 0 | 0 | 0 |

Executed tests:

- `tests/scanner/test_redirect_validation.py`
  - `test_a_same_host_redirect_is_followed`
  - `test_a_relative_location_is_resolved_against_the_current_url`
  - `test_a_cross_host_redirect_to_a_listed_hostname_is_followed`
  - `test_a_cross_host_redirect_to_an_unlisted_hostname_is_refused`
  - `test_a_same_organization_is_never_a_reason_to_follow`
  - `test_an_https_to_http_downgrade_is_refused`
  - `test_an_http_to_https_upgrade_is_followed`
  - `test_an_http_to_http_redirect_is_followed`
  - `test_a_non_default_port_is_refused` × 4
  - `test_a_default_port_written_out_is_followed`
  - `test_a_non_http_scheme_is_refused`
  - `test_an_ip_literal_target_is_refused`
  - `test_credentials_in_a_location_are_refused`
  - `test_a_loop_is_not_followed`
  - `test_a_missing_location_is_not_followed` × 3
  - `test_a_malformed_location_is_not_followed` × 5
  - `test_a_secret_in_a_refused_location_is_not_returned`
  - `test_every_redirect_status_is_recognised`
  - `test_a_same_host_redirect_is_followed_and_recorded`
  - `test_a_redirect_to_a_listed_hostname_is_followed_with_the_new_host_header`
  - `test_a_redirect_to_an_unlisted_hostname_is_not_requested`
  - `test_a_redirect_to_a_private_address_is_not_requested`
  - `test_a_redirect_to_a_metadata_address_is_not_requested`
  - `test_a_redirect_to_a_non_default_port_is_not_requested`
  - `test_an_https_to_http_downgrade_is_not_requested`
  - `test_a_redirect_loop_stops`
  - `test_redirects_can_be_disabled`
  - `test_the_redirect_cap_is_configurable`
- `tests/scanner/test_scope_enforcement.py`
  - `test_a_verified_asset_that_was_not_listed_is_not_followed`
  - `test_a_redirect_to_a_listed_hostname_is_followed`
  - `test_an_assessment_is_refused_after_the_target_changed_until_it_is_verified_again` × 2
- `tests/scanner/test_https_group.py`
  - `test_tls_001_fires_when_port_443_refuses_the_connection`
  - `test_tls_001_fires_when_the_handshake_times_out`
  - `test_tls_001_fires_when_port_443_answers_in_clear_text`
  - `test_tls_001_is_silent_when_https_works`
  - `test_http_001_fires_when_port_80_serves_content`
  - `test_http_001_fires_when_port_80_redirects_to_another_clear_text_url`
  - `test_http_001_fires_when_port_80_redirects_to_itself`
  - `test_http_001_is_silent_when_port_80_redirects_to_https`
  - `test_http_001_is_silent_when_nothing_listens_on_port_80`
  - `test_http_001_is_not_assessed_when_port_80_redirects_out_of_scope`
  - `test_http_001_is_not_assessed_when_port_80_redirects_to_a_non_default_port`
  - `test_http_001_is_not_assessed_when_port_80_times_out`
  - `test_http_001_is_suppressed_when_https_is_unavailable`
  - `test_http_002_fires_when_the_https_landing_page_redirects_to_http`
  - `test_http_002_fires_after_a_same_host_https_redirect_that_downgrades`
  - `test_http_002_is_silent_for_a_same_host_https_redirect`
  - `test_http_002_is_silent_for_a_cross_host_redirect_to_a_listed_hostname`
  - `test_a_redirect_to_an_unlisted_hostname_is_recorded_and_not_followed`
  - `test_a_landing_page_that_cannot_be_fetched_produces_no_finding`
  - `test_the_group_uses_two_of_the_four_fetch_chains_of_a_hostname`
- `tests/scanner/test_runner.py`
  - `test_a_complete_assessment_of_two_hostnames`
  - `test_the_request_budget_is_four_chains_per_hostname`
  - `test_every_connection_is_one_request_or_one_handshake`
  - `test_a_smaller_request_budget_leaves_the_last_fetch_not_assessed`
  - `test_the_progress_sink_receives_every_job_in_order`
  - `test_the_progress_sink_is_told_when_each_group_starts`
  - `test_a_group_that_does_not_run_is_never_reported_as_started`
  - `test_a_sink_without_a_started_method_still_receives_every_result`
  - `test_the_scope_may_be_written_in_another_case`
  - `test_a_target_or_scope_that_is_not_exactly_the_approved_list_is_refused` × 11
  - `test_the_hostname_limit_is_the_configured_constant`
  - `test_a_redirect_to_an_unlisted_hostname_is_not_followed`
  - `test_a_hostname_that_does_not_resolve_is_not_assessed`
  - `test_a_private_address_stops_the_assessment_before_any_connection`
  - `test_a_loopback_answer_is_refused_by_the_production_policy`
  - `test_the_tls_handshake_budget_fails_only_the_tls_group`
  - `test_the_dns_query_budget_leaves_the_dns_group_not_assessed`
  - `test_a_group_that_fails_does_not_stop_the_others`
  - `test_cancellation_before_the_start_skips_every_group`
  - `test_cancellation_between_groups_skips_the_rest`
  - `test_cancellation_before_the_second_hostname_leaves_the_first_result_unused`
  - `test_an_expired_deadline_skips_every_group`
  - `test_a_deadline_that_passes_mid_host_truncates_the_assessment`
  - `test_the_deadline_is_the_budget_for_the_first_host_plus_the_extra_host_allowance`
  - `test_the_result_records_when_the_assessment_ran`
- `tests/assets/test_probes.py`
  - `test_the_probe_targets_are_fixed`
  - `test_the_probe_targets_use_the_normalized_hostname`
  - `test_the_system_resolver_queries_only_the_txt_record_of_the_given_name`
  - `test_the_system_resolver_joins_a_value_split_across_strings`
  - `test_the_system_resolver_reports_an_empty_answer_without_an_error`
  - `test_the_system_resolver_reports_failures_as_reasons` × 4
  - `test_the_system_resolver_uses_its_timeout`
  - `test_public_addresses_are_allowed` × 12
  - `test_non_public_addresses_are_denied` × 39
  - `test_resolve_addresses_asks_for_the_https_port`
  - `test_the_file_fetch_sends_one_plain_get_to_the_exact_url`
  - `test_the_file_fetch_refuses_a_url_that_is_not_https_on_443` × 9
  - `test_the_file_fetch_allows_the_default_https_port_spelled_out`
  - `test_the_file_fetch_refuses_a_non_public_destination` × 7
  - `test_the_file_fetch_refuses_an_ip_literal` × 2
  - `test_the_file_fetch_reports_a_name_that_cannot_be_resolved`
  - `test_the_file_fetch_does_not_follow_a_redirect_and_fails_on_any_other_status` × 13
  - `test_the_file_fetch_accepts_a_body_at_the_limit`
  - `test_the_file_fetch_refuses_a_body_over_the_limit`
  - `test_the_file_fetch_decodes_a_body_that_is_not_utf8`
  - `test_the_file_fetch_decodes_a_gzip_body_and_caps_the_decoded_size`
  - `test_the_file_fetch_reports_transport_failures_as_reasons` × 4
  - `test_the_file_fetch_reports_a_certificate_that_is_not_trusted`
  - `test_the_file_fetch_reports_a_response_that_is_not_http` × 2
  - `test_the_file_fetch_connects_only_to_the_validated_address`
  - `test_the_file_fetch_ignores_proxy_environment_variables`
  - `test_every_fetch_error_is_a_documented_reason`
  - `test_the_default_probes_are_the_system_implementations`
  - `test_the_default_file_fetcher_resolves_with_the_system_resolver`
  - `test_the_default_resolver_uses_the_dns_timeout`
  - `test_any_object_with_the_method_satisfies_the_resolver_protocol`
- `tests/scans/test_scan_api.py`
  - `test_starting_a_scan_queues_it_with_its_scope_and_its_planned_jobs`
  - `test_reading_a_scan_returns_its_scope_and_the_progress_of_every_check_group`
  - `test_a_scan_covers_the_primary_asset_and_up_to_three_more`
  - `test_more_than_three_additional_assets_is_refused`
  - `test_a_repeated_asset_is_refused` × 2
  - `test_an_additional_asset_of_another_type_is_refused`
  - `test_an_unverified_asset_is_refused`
  - `test_an_unknown_or_deleted_asset_is_not_found`
  - `test_a_hostname_that_an_active_scan_holds_is_refused`
  - `test_an_unverified_email_address_cannot_start_a_scan`
  - `test_starting_a_scan_requires_the_csrf_header_and_a_known_body`
  - `test_starting_scans_is_rate_limited_per_organization`
  - `test_a_broker_outage_fails_the_scan_and_reports_the_queue_unavailable`
  - `test_listing_scans_is_paginated_filtered_and_newest_first`
  - `test_an_assets_scans_are_every_scan_whose_scope_contains_it`
  - `test_a_scan_that_does_not_exist_is_not_found`
  - `test_only_one_of_two_simultaneous_requests_for_a_hostname_wins`
  - `test_two_simultaneous_overlapping_scopes_in_opposite_order_cannot_deadlock`
- `tests/scans/test_scan_scope.py`
  - `test_the_scope_names_exactly_the_assets_that_were_approved`
  - `test_two_active_scans_cannot_hold_the_same_hostname`
  - `test_a_released_hostname_can_be_held_by_another_scan`
  - `test_the_same_hostname_may_be_assessed_in_two_organizations`
  - `test_a_queued_scan_cancelled_through_the_api_releases_its_hostnames`
  - `test_a_scan_cancelled_by_the_deletion_of_its_organization_releases_its_hostnames`
  - `test_the_worker_may_release_a_hostname_but_never_add_one`
  - `test_the_worker_may_never_delete_anything`
  - `test_the_worker_sees_only_the_organization_of_its_transaction`
  - `test_the_worker_may_never_read_users`
  - `test_the_worker_notifies_the_requesting_user_without_reading_users`

#### Gate 6 — Severity rules and evidence wording

**10 tests, 10 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 0.0 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/scanner/test_rules_catalog.py` | 10 | 10 | 0 | 0 | 0 |

Executed tests:

- `tests/scanner/test_rules_catalog.py`
  - `test_the_catalog_has_forty_rules_with_unique_ids`
  - `test_every_rule_belongs_to_exactly_one_check_group`
  - `test_every_rule_has_complete_texts`
  - `test_the_catalog_version_is_recorded`
  - `test_the_severity_legend_explains_every_severity`
  - `test_the_spf_and_dmarc_texts_match_the_apex_only_lookup`
  - `test_the_cookie_rules_are_informational`
  - `test_a_finding_carries_a_rule_id_and_evidence_and_no_text`
  - `test_a_check_cannot_emit_a_rule_that_is_not_in_the_catalog`
  - `test_every_rule_has_a_test_where_it_fires_and_a_test_where_it_stays_silent`

#### Gate 7 — Audit retention and the append-only log

**13 tests, 13 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 0.1 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/audit/test_audit_retention.py` | 13 | 13 | 0 | 0 | 0 |

Executed tests:

- `tests/audit/test_audit_retention.py`
  - `test_audit_triggers_exist`
  - `test_purge_function_is_security_definer_owned_by_the_purger`
  - `test_application_role_may_append_but_never_change_audit_rows`
  - `test_retention_purge_removes_only_rows_older_than_the_cutoff`
  - `test_purge_is_audited_in_the_same_transaction`
  - `test_purger_identity_cannot_delete_a_row_inside_the_retention_period`
  - `test_purge_rejects_batch_limits_outside_the_hard_maximum`
  - `test_application_role_cannot_bypass_the_audit_log`
  - `test_row_triggers_refuse_changes_for_every_role_that_can_see_the_rows`
  - `test_retention_role_has_no_direct_table_access`
  - `test_retention_policy_is_seeded_and_read_only`
  - `test_organization_deletion_keeps_every_audit_row`
  - `test_audit_rows_are_tenant_scoped_for_the_application_role`

#### Gate 8 — Ownership verification

**56 tests, 56 passed, 0 failed, 0 skipped, 0 errors.** The recorded test durations sum to 5.5 s.

| File | Tests | Passed | Failed | Skipped | Errors |
|---|---:|---:|---:|---:|---:|
| `tests/verification/test_challenge_lifecycle.py` | 56 | 56 | 0 | 0 | 0 |

Executed tests:

- `tests/verification/test_challenge_lifecycle.py`
  - `test_issue_returns_the_exact_record_name_and_value`
  - `test_issue_returns_the_exact_file_url_and_value`
  - `test_issue_uses_the_normalized_hostname`
  - `test_issue_refuses_an_invalid_method` × 4
  - `test_only_the_hash_is_stored_and_the_value_is_never_returned_again`
  - `test_a_new_challenge_supersedes_the_pending_one`
  - `test_issue_requires_the_csrf_header_and_a_session`
  - `test_issuing_for_an_unknown_or_deleted_asset_is_not_found`
  - `test_dns_verification_succeeds_with_the_exact_value`
  - `test_dns_verification_ignores_surrounding_whitespace`
  - `test_dns_verification_finds_the_value_among_other_records`
  - `test_dns_verification_fails_when_the_record_is_missing` × 2
  - `test_dns_verification_fails_on_a_value_that_does_not_match` × 7
  - `test_dns_verification_fails_when_the_lookup_fails`
  - `test_http_verification_succeeds_with_the_exact_body`
  - `test_http_verification_fails_for_a_specific_reason` × 14
  - `test_a_failed_attempt_does_not_consume_the_challenge`
  - `test_the_attempt_cap_fails_the_challenge`
  - `test_an_expired_challenge_is_refused`
  - `test_an_expired_challenge_reads_as_expired_in_the_history`
  - `test_a_used_challenge_is_never_accepted_again`
  - `test_a_verified_value_cannot_verify_a_later_challenge`
  - `test_two_concurrent_attempts_with_the_correct_value_succeed_once`
  - `test_two_challenges_issued_at_once_leave_one_pending`
  - `test_a_challenge_is_bound_to_its_asset`
  - `test_a_challenge_is_bound_to_its_organization`
  - `test_an_unknown_challenge_is_not_found_and_nothing_is_probed`
  - `test_changing_the_target_cancels_the_challenge`
  - `test_deleting_the_asset_cancels_the_challenge_and_hides_everything`
  - `test_the_history_is_paginated_and_never_shows_a_value`
  - `test_issuing_and_verifying_share_one_rate_limit`
  - `test_only_a_verified_asset_that_is_not_deleted_is_scannable`
  - `test_no_asset_route_starts_an_assessment`

## 4. Acceptance criteria 1–15

| # | Criterion (abridged) | State | Evidence | What the evidence does not cover |
|---|---|---|---|---|
| 1 | A new user can register, log in, and see a dashboard with honest empty states and no numbers | Met | `tests/auth/test_registration.py`, `tests/auth/test_login.py`, `tests/dashboard/test_summary_api.py` (`test_an_organization_without_data_gets_zeros_and_an_empty_activity_list`); the WP10 browser check (registration signs in; the empty list pages say what to do); the dashboard page, read at WP12 | The dashboard page has no component test and was not part of the browser check |
| 2 | An asset cannot be assessed until ownership is verified; the challenge is issued for the exact record name or file path, is stored only as a hash, expires, is single use, and every failure has a clear reason | Met | Gate 8 (56 tests); `tests/assets/test_probes.py` (114 tests, Gate 5); `tests/scans/test_scan_api.py::test_an_unverified_asset_is_refused` (Gate 5) | The HTTP file method is tested with an injected resolver and connect function only; it was not exercised end to end (Section 9) |
| 3 | An assessment shows progress, completes, and produces findings with evidence, severity, evidence status, remediation, and verification steps | Met | `tests/scans/`, `tests/worker/test_scan_task.py`, `tests/findings/`; the WP5-B local demonstration (`docs/03`) | No assessment of a public domain was ever run (Section 9) |
| 4 | A repeat assessment preserves history, deduplicates findings, and marks findings that are no longer detected | Met | `tests/scans/test_persistence.py`, `tests/findings/test_scan_findings.py` | — |
| 5 | A PDF report downloads and contains the executive summary, asset information, assessment date, findings with severity, evidence, risk explanations, and remediation | Met | `tests/reports/test_report_pdf.py`, `test_report_collector.py`, `test_reports_api.py`, `test_report_storage.py` (Gate 2, 48 tests) | The report prints the finding's description as the risk explanation, under the heading "Why this matters"; the catalog's separate rationale is not printed |
| 6 | Every dashboard value comes from real data; charts show empty states until data exists | Met | `tests/dashboard/test_summary_api.py`, `test_trends_api.py`, `test_severity_distribution_api.py`; the dashboard page, read at WP12 | The dashboard page has no component test; its empty states were verified by reading the code |
| 7 | Later-phase navigation items are clearly labeled and contain no dead controls | Met | `components/layout/shell.test.tsx` (the three links carry "Soon"; `/infrastructure` shows "Coming soon"), `lib/navigation.test.ts`, `components/ui/states.test.tsx`; the three pages, read at WP12 | The pages do not name the phase they belong to, although `docs/07` says they stay "Coming soon" with their phase |
| 8 | The cross-tenant, egress security, and scanner validation suites pass, including the redirect-scope regression | Met | Gates 3, 4, and 5 (216, 199, and 240 tests) | — |
| 9 | The role matrix tests pass for all four roles and come from the enforced matrix; every non-public route declares an action; operator role assignment is authenticated, constrained, and audited; no API route changes membership or roles | Met | `tests/core/test_permissions.py` (7), `tests/auth/test_permissions_dependency.py` (115), `tests/security/test_route_inventory.py` (3), `tests/organizations/test_members_cli.py`, `tests/organizations/test_members_api.py` (the member list), `tests/auth/test_users_cli.py` (`test_no_api_route_creates_a_user`) | — |
| 10 | Verification and reset links work from the development outbox, and no token appears in any log | Met | Gate 1 (18 tests), including `test_no_token_appears_in_any_log_record_or_response`; the `/verify-email` and `/reset-password` pages; the WP10 browser check opened the verification link | The reset link was not opened in a browser, and the reset-password page has no component test |
| 11 | A report can be downloaded by its own organization and returns 404 for another | Met | `tests/reports/test_report_cross_tenant.py` (7 tests, Gate 3) | — |
| 12 | This report lists only tests that were run, with their real results | Met | Sections 3 and 5 | — |
| 13 | A cross-host redirect is followed only when its hostname is in the assessment's approved scope; the scope is stored with the scan, is the scanner's allow-list, and does not change | Met | `tests/scanner/test_scope_enforcement.py::test_a_verified_asset_that_was_not_listed_is_not_followed` (4 tests in the file), `test_redirect_validation.py` (37), `tests/scans/test_scan_scope.py` (11), all in Gate 5 | — |
| 14 | Deleting an organization removes its tenant data and report files and keeps every audit record; the application role cannot alter the audit log, call the purge, assume a purge role, disable the triggers, or change the policy; the retention command removes only records older than the policy period and audits itself | Partly met | `tests/organizations/test_organization_deletion.py` (`test_purge_removes_tenant_data_and_keeps_every_audit_row`); Gate 7 (13 tests) | The retention command of the third sentence does not exist. The database function it would call is implemented and tested: it removes only audit rows older than the cutoff and writes its own audit row in the same transaction (Gate 7). `python -m app.cli retention run` has no implementation (Section 6, item 3) |
| 15 | Every acceptance gate has run and passed | Met | Section 3: 800 tests, all passed | — |

## 5. Test runs

### 5.1 Environment

| Component | Version |
|---|---|
| Python | 3.11.2, with OpenSSL 3.0.20 |
| Node.js and npm | 22.22.3 and 10.9.8 |
| PostgreSQL (tests and development) | 16.2, through `pgserver` 0.1.4 |
| Redis (tests and development) | 6.2.14, through `redislite` 6.2.912183 |
| pytest and pytest-cov | 9.2.0 and 7.1.0 |
| ruff and mypy | 0.17.6 and 2.4.1 (strict) |
| Alembic and pip-audit | 1.20.1 and 2.10.1 |
| Vitest, Next.js, TypeScript, ESLint | 5.1.2, 16.5.0, 5.9.3, 9.39.5 |

The backend tests ran against their own PostgreSQL and Redis in a temporary
directory. The development services, the API, the workers, and the preview were
left running and were not written to. Three PostgreSQL server processes from
earlier test runs, started between 11:36 and 11:45 UTC, were still alive under
`/tmp/cybershield-test-*`; the two WP12 runs started and stopped their own.

### 5.2 Commands and results

All commands were run on 2026-12-12, from `backend/` unless stated.

| Command | Result |
|---|---|
| the gate command of §3.1 | `800 passed, 2 warnings in 64.30s (0:01:04)`, exit 0 |
| `./.venv/bin/pytest -q --cov=app --cov-report=term-missing:skip-covered` | `1820 passed, 3 warnings in 317.73s (0:05:17)`, exit 0. Coverage `TOTAL 7684 159 1576 80 97%` |
| `./.venv/bin/ruff format --check app tools migrations tests` | `242 files already formatted`, exit 0 |
| `./.venv/bin/ruff check app tools migrations tests` | `All checks passed!`, exit 0 |
| `./.venv/bin/mypy` | `Success: no issues found in 119 source files`, exit 0 |
| `./.venv/bin/alembic check` | `No new upgrade operations detected.`, exit 0 |
| `./.venv/bin/pip-audit -r requirements.txt --strict` | `No known vulnerabilities found`, exit 0 |
| `./.venv/bin/pip-audit -r requirements-dev.txt --strict` | `No known vulnerabilities found`, exit 0 |
| `npm run lint` (from `frontend/`) | exit 0, no findings |
| `npm run typecheck` (from `frontend/`) | exit 0 |
| `npm test` (from `frontend/`) | `Test Files 34 passed (34)`, `Tests 270 passed (270)`, exit 0 |
| `npm audit --omit=dev --audit-level=high` (from `frontend/`) | `found 0 vulnerabilities`, exit 0 |
| `npm run build` (in a copy of `frontend/`) | exit 0; 18 static pages |

The three warnings of the full suite are the two of the gate run and a
`cryptography` deprecation warning about DSA, raised by
`tests/scanner/test_tls_probe.py::test_a_key_type_the_scanner_does_not_know_is_reported_as_unknown`.

The frontend build ran in a copy at `/tmp/wp12-scratch/frontend-build`, which
was removed afterwards, because an in-place build replaces the `frontend/.next`
directory that the running preview serves. After the run `frontend/.next/BUILD_ID`
was unchanged, and the preview answered `200` on `/health/ready` through ports
3000 and 8000.

### 5.3 Document checks

| Check | Result |
|---|---|
| Every application route is in `docs/api.md`, and the route tables name no route the application lacks | 46 of 46; the four routes named under "Deferred routes" do not exist in the application |
| The rule sections of `docs/rules.md` are the catalog's rules, each with its title, severity, evidence status, and version | 40 of 40 |
| Every setting is in `.env.example` | 97 of 97 (74 active keys, 23 commented); no unknown key |
| The commands in `README.md` and `docs/runbook.md` | The `app.cli` subcommands, the three `tools/dev_services.py` commands, the `alembic` subcommands, and the `npm run` scripts named in the two documents were checked against the program's `--help` output or the frontend's script list, and exist: `db bootstrap`, `outbox latest`, `users create`, `members add`, `members set-role`, `members remove`, `organizations purge`; `up`, `status`, `down`; `upgrade head`, `downgrade base`, `current`, `check`; `dev`, `build`, `lint`, `typecheck`. The documents also name `npm test` and `npm start` (aliases of the `test` and `start` scripts), `npm ci` and `npm audit` (npm's own commands), the tool commands `uvicorn`, `celery`, `next start`, `pytest`, `ruff`, `mypy`, `pip-audit`, `pip install`, and `python3.11 -m venv`, and `python -m app.cli retention run`, which both documents name as not implemented. The `pg_dump`, `pg_restore`, and `tar` invocations of the backup procedure in `docs/runbook.md` §7 were run in the PKG-7 rehearsal and checked against each tool's `--help` (Section 11) |
| Every relative link in the new and changed documents resolves | The 40 internal anchors of `docs/rules.md` resolve to their headings, and the documents contain no relative markdown link. Of the 325 backticked path references, 284 resolve to a file; 31 are the shorthand `docs/01` to `docs/09`, each of which names exactly one file; 6 name the operator-created `.env`; 2 name roadmap test files the repository does not use; 2 name `docs/reference/`, which `docs/01` says was never added |
| External links | The 61 external links (43 distinct) of `docs/rules.md` were not fetched: this environment has no outbound access to those hosts |
| No secret pattern in the new and changed files | No private key, cloud or API token, JWT, or URL with a password was found. Every credential in `.env.example` is `CHANGE_ME`. The eight high-entropy strings are setting names, the repository path, the branch name, and a temporary directory |
| Read-through of the documents | Five statements in `docs/rules.md` and `docs/api.md` were corrected: the sentence on paths relative to `/api/v1`, the `{id}` shorthand for path parameters (10 occurrences), the note on the bound observations list, and two notes that named the catalog's rationale as shown with a finding. Every text of the 40 rule sections equals the catalog's (title, group, description, rationale, remediation, verification steps, and references). The other statements were checked against the code; `docs/09` §8.6 lists the corrections in the other documents, and `docs/09` §8.10 lists the corrections made after the commit |

### 5.4 CI

One `workflow_dispatch` run of the CI workflow is dispatched on this commit
after it is pushed. Its result is reported to the owner and was not recorded in
this section (D7(a)); Section 10 records it. The last CI run recorded in the
documents before that is WP11's: run `49003428353` on `4e0f069`, success, with
both jobs successful.

## 6. Incomplete or unverified items

| # | Item | State | Reason | Record |
|---|---|---|---|---|
| 1 | Notifications API and the top-bar bell | Not implemented | Outside WP12's scope (D4(a)) | `docs/09` §3.4 |
| 2 | Audit-log read API and its Settings view | Not implemented | Outside WP12's scope (D4(a)) | `docs/09` §3.4 |
| 3 | `python -m app.cli retention run` | Not implemented | D3(d): no retention code | `docs/09` G2 |
| 4 | Organization-deletion dialog | Not implemented | The route and the purge command exist; no page calls the route | `docs/09` G13 |
| 5 | Demo seed | Not implemented | Optional in the roadmap | `docs/09` §3.4 |
| 6 | Dockerfiles and a Compose file | Not written | WP11 D6 was not approved | `docs/09` §3.4 |
| 7 | Rate limit on `POST /api/v1/auth/change-password` | Not implemented | WP11 D8 was not approved | `docs/08` §8.8 |
| 8 | Supply chain: npm development audit in CI, dependency hashes, SHA-pinned Actions, scheduled audit, SBOM | Not implemented | WP11 D5(b)–(f) were not approved | `docs/09` §3.4 |
| 9 | Index on `finding_events` (WP8 D15) | Not implemented | D15 was a proposal and was not approved | `docs/05` |
| 10 | Manual acceptance on a domain the owner controls | Not run | No outbound HTTPS or public DNS in this environment | `docs/09` G4 |
| 11 | The eight-step production-readiness test | Not run | Same | `docs/02` |
| 12 | Playwright smoke test | Not installed, not run | Optional in the roadmap | `docs/09` G4 |
| 13 | HTTP file verification end to end | Not run | The probe's egress policy denies loopback and has no test switch | `docs/03` |
| 14 | Assessment of a public domain | Never run | No outbound HTTPS or public DNS | `docs/03` |
| 15 | Backup and restore | Rehearsed on an isolated database; not verified in production | The two backup commands and the two restore commands were run on a database with one synthetic organization and one report file (Section 11). Not rehearsed: a restore over a database that holds data, a restore into another cluster, the production backup role over TLS, and the post-restore check through the API | `docs/runbook.md` §7, §13 |
| 16 | A production start | Not run in a production environment | No production environment here. A production-mode start against an isolated database was made: the API and one worker started, and the readiness probe answered `200` (Section 11) | `docs/runbook.md` §3, §13 |
| 17 | Organization purge on real data | Not run on real data; rehearsed on a synthetic organization | The command purged the synthetic organization of an isolated database: 16 tenant rows in 12 tables, the organization row, and the report file were removed, and all five audit rows stayed (Section 11). The organization was small, so each table was one batch | `docs/runbook.md` §6, §13 |
| 18 | `alembic downgrade` on a database with data | Exercised on an isolated database; not on a production database | After a fresh backup, `alembic downgrade base` and `alembic upgrade head` were run on a database that held audit, user, and e-mail token rows (Section 11). The schema after the round trip was identical to the schema before it, and all data was gone. The four `downgrade()` functions also run on empty databases in `tests/db/test_migrations.py` | `docs/runbook.md` §11, §13 |
| 19 | Reconnection after a broker restart | No backend test | Covered by `tools/feasibility/test_celery.py` and the WP5-B demonstration | `docs/09` G8 |
| 20 | Component tests for the pages WP10 did not write | Not written | Out of WP10's scope | `docs/07` |
| 21 | The status line at the top of `docs/01` | Corrected after the commit | It said that WP0 to WP2 were complete and WP3 onward was next. D6(a) approved the update of Section 8 only | `docs/01`, line 3 |
| 22 | The comment on `RETENTION_DATABASE_URL` in `.env.example` | Corrected after the commit | It said the role is used only by `app.cli retention run`, a command that does not exist. D6(a) approved two commented lines only | `.env.example` |
| 23 | The format of this report | Provisional | Document 3 has never been committed | `docs/09` G1 |
| 24 | `main` | Behind | `main` contains WP0 to WP8; WP9 to WP12 are on the feature branch | `docs/09` G11 |
| 25 | The CI result of this commit | Recorded in Section 10 | The run happened after the commit; its result was added to this document after it | `docs/09` G10, D7(a) |
| 26 | The application role can write to `alembic_version` | Open; no permission changed | Migration `0001` grants `cybershield_app` `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on every table in `public`, and Alembic's version table is one of them. No application code writes to the table. Observed during the downgrade rehearsal (Section 11); a review decides whether a later migration revokes it | `docs/runbook.md` §5 |

## 7. Deviations from the roadmap

1. **Package numbering.** The roadmap's WP5 was split into WP5-A (the scanner
   package) and WP5-B (the worker and assessments, the roadmap's WP6); the
   roadmap's WP7 (the findings API) is the project's WP6; there is no package
   numbered WP7.
2. **Frontend routes.** `/website-scans` and `/vulnerabilities` instead of
   `/scans` and `/findings` (WP10 decision D2). The API paths are unchanged.
3. **Gate file names.** `test_redirect_validation.py` and
   `test_rules_catalog.py` instead of `test_redirects.py` and
   `test_rule_catalog.py` (WP11 decision D1).
4. **Two verification routes.** `POST /assets/{asset_id}/verify/challenge` and
   `POST /assets/{asset_id}/verify` instead of one `POST /assets/{id}/verify`
   (roadmap C7 permits the split).
5. **Pinned dependency versions.** The roadmap's table lists the registry
   releases checked on 2026-12-03 and says that exact versions are pinned at
   implementation. The pinned versions that differ are TypeScript 5.9.3 (roadmap
   7.0.2; `eslint-config-next` 16.5.0 accepts `>=4.8.4 <6.1.0`), ESLint 9.39.5
   (roadmap 10.16.0), lucide-react 1.88.0 (roadmap 1.87.0), and cryptography
   51.0.1 (roadmap 51.0.0). `@fontsource-variable/inter` replaces
   `@fontsource/inter`. Playwright, optional in the roadmap, is not installed.
   The roadmap's row for the frontend test tools gives two versions for three
   packages, so no Testing Library version can be read from it; the pinned
   packages are `@testing-library/react` 16.3.3, `@testing-library/dom` 10.4.2,
   `@testing-library/user-event` 14.6.15, and `@testing-library/jest-dom` 8.0.0.
   Packages the table does not name are `packaging`, `email-validator`, and
   `idna` (runtime); `pip-audit`, `pgserver`, `redislite`, and `pypdf`
   (development); and `@fontsource-variable/jetbrains-mono`, `react-is`,
   `jsdom`, and `vite` (frontend).
6. **CI does more than the roadmap's sentence.** §5.8 says that CI runs the
   frontend lint, type check, and build. The workflow also runs the frontend
   tests and `npm audit`, and audits the backend's development requirements
   (WP11 decision D5(a)).
7. **Development Redis is 6.2.14**; the production target is Redis 7 (roadmap
   F6).
8. **The runbook has no retention cron and no backup rotation**, because the
   retention command does not exist and the roadmap defines no rotation (D3(d),
   D9(a)).

## 8. Known limitations and residual risks

- **Process-level separation only.** The worker is a separate process, not a
  container, and there is no network-level egress enforcement. A user who
  verifies a domain they control and points it at a third party's address can
  make the platform send a small, fixed set of benign requests there (roadmap
  R2).
- **The rate limiter fails closed.** When Redis is unavailable, the limited
  routes answer `503` instead of allowing unlimited attempts.
- **No MFA and no invitations** (Phase 4).
- **A scan cannot be interrupted mid-request.** Cancellation is noticed between
  two check groups (`docs/03`).
- **The sweep waits for a running assessment** on a single worker (`docs/03`).
- **A retry never re-probes.** A database failure after the claim ends the scan
  (`docs/03`).
- **A report whose worker died stays `generating`** until the next request for
  the same assessment; no sweep looks for it.
- **Nothing expires.** `retention_until` is recorded and never enforced, and the
  findings of a soft-deleted asset stay (`docs/04`).
- **Scan findings are not a snapshot** (`docs/04`).
- **The stored per-scan posture score does not follow triage.** The current
  score comes from `GET /findings/summary` (`docs/04`).
- **No full-text search** (`docs/04`).
- **Scanner limits.** SPF and DMARC are read at the zone apex only; TLS-005 is
  inferred from the leaf certificate; TLS-012 has no live positive test; a
  server that presents no certificate has its certificate rules recorded as not
  assessed (`docs/02`).
- **`pip-audit` on the virtual environment itself** reports advisories for the
  environment's own `pip` and `setuptools`. The two requirements files are clean
  (`docs/02`).
- **The cross-tenant ledger proves that a named test exists for each
  organization-scoped route**, not what every named test asserts (`docs/08`
  §8.8).
- **The TLS suite asserts specific OpenSSL verification codes** (62, 10, 18, and
  20), measured on Python 3.11.2 with OpenSSL 3.0.20 (`docs/08` §8.8).
- **The WP11 review was a targeted review against §5.7 and the gates, not a
  penetration test** (`docs/08` §8.8).
- **No metrics and no tracing** (roadmap §2.5, item 11).

## 9. Not run

- The manual acceptance on a domain the owner controls (§5.8).
- The eight-step production-readiness test of `docs/02`.
- The assessment of a public domain.
- The HTTP file verification end to end.
- The optional Playwright smoke test.
- A browser pass against the running preview (D2(a)).
- A repeat of the WP5-B isolated end-to-end run (D2(a)).
- A production start, a backup, a restore, and an organization purge in a
  production environment or on real data, and the retention purge. The backup,
  restore, and purge procedures were rehearsed on an isolated database
  (Section 11).

## 10. Addendum: the CI result, and the corrections made after the commit

This section was added after the WP12 commit, in the documentation pass that
followed the Phase 1 closure review. The sections above describe the tree at
that commit. No test result, count of tests, or gate result changed in this
pass, and no application code, test, migration, dependency, or configuration
value was touched.

**The CI result of the WP12 commit** (Section 5.4; item 25 of Section 6).

| Field | Value |
|---|---|
| Run | `49013658515`, `workflow_dispatch`, attempt 1 |
| Commit | `8835aaa8387a98b99317bc2c4c9c28273ab9357c` |
| Result | success; created at 19:02:35 UTC and completed at 19:09:41 UTC on 2026-12-12 |
| Frontend job | success; 19:02:40 to 19:03:38 UTC |
| Backend job | success; 19:02:40 to 19:09:40 UTC |

The only annotations were two warnings that Node.js 20 is deprecated, one for
each job: `actions/checkout@v4`, `actions/setup-node@v4`, and
`actions/setup-python@v5` target Node.js 20 and were forced to run on Node.js
24. No other run was made on the branch after it.

**Corrections.** The closure review found statements that did not match the
tree. They were corrected as follows.

- Criterion 9 of Section 4 names `tests/organizations/test_members_api.py` and
  `tests/auth/test_users_cli.py` beside the files it already named.
- The commands row of Section 5.3 says which commands were checked and which
  were only named.
- Item 15 of Section 6: `pg_dump` and `pg_restore` are not on `PATH` here, but
  both ship with the `pgserver` bundle in the backend virtualenv (16.2). A
  read-only `pg_dump --schema-only` of the development database succeeded
  during the review; the backup and restore procedures of `docs/runbook.md` §7
  remain unexecuted.
- Item 18 of Section 6: the downgrades run on empty databases in
  `tests/db/test_migrations.py`; none was run on a database with data.
- Items 21 and 22 of Section 6 are closed: the status line of `docs/01` and the
  comment on `RETENTION_DATABASE_URL` in `.env.example` were corrected.
- The document checks of Section 5.3 were re-run on the corrected documents;
  the counts in the links and secrets rows are the re-run's.

The format of this report is still provisional: Document 3 has not been
committed (item 23 of Section 6).

## 11. Addendum: the PKG-7 readiness rehearsals

This section was added after the PKG-7 rehearsals of 2026-12-12. The rehearsals
ran on the documentation commit `e751636`, the commit before this one. No
application code, test, migration, dependency, or configuration value was
changed for the rehearsals, and no result in Sections 3 to 5 changed. The
statements of Section 10 about items 15 and 18 describe the state before these
rehearsals.

**The rehearsal environment.** An isolated database, `cybershield_rehearsal`,
was created on the development cluster beside the development database, which
was not written to. It was migrated to head and seeded with one synthetic
organization: one user, one verified asset, one completed assessment with five
jobs, one finding, one report with its file, and three audit rows. Every
rehearsal command ran in a process whose environment named that database only.
The two scratch databases were kept, and the dumps and scratch files are in
`/tmp/pkg7-rehearsal`, outside the repository.

**Backup and restore** (item 15). `pg_dump --format=custom` (84,989 bytes) and
`tar --create --gzip` (294 bytes) exited 0. The dump was restored with
`pg_restore --clean --if-exists` into a second, empty database in the same
cluster, where the four roles already existed, and the archive was extracted
into an empty directory: both exited 0 with no warning. Row counts were equal in
all 15 tables, the restored report file's SHA-256 equalled the value in its row,
the application role saw no asset row without a tenant context and the one row
with it, `alembic current` reported the head revision, and `alembic check` found
no pending change. The tools were `pg_dump`, `pg_restore`, and `psql` 16.2 from
the `pgserver` bundle, called by their full path; their options were checked
against `--help`.

**Organization purge** (item 17). The synthetic organization was marked for
deletion through `request_deletion` in `app/modules/organizations/service.py`,
the function the API route calls, with the owner's password and slug: one
session was revoked and the audit row `organization.deletion_requested` was
written. `python -m app.cli organizations purge` then removed 16 tenant rows in
12 tables (reports 1, finding events 1, findings 1, scan jobs 5, scan scope 1,
asset components 1, scans 1, asset verifications 1, assets 1, notifications 1,
memberships 1, sessions 1) and the organization row, and wrote
`organization.purged` with the counts. Afterwards `organizations` and every
tenant table were empty, the report file and its directory were gone from the
report volume, and all five audit rows were present. The application role was
refused `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_logs` and the execution of
`audit_retention_purge`; the table owner was refused the same three statements
by the triggers. The user account row and its e-mail token stayed. The
organization was small, so each table was one batch; batching and resumption are
covered by `tests/organizations/test_organization_deletion.py`.

**Migration downgrade and upgrade** (item 18). A fresh backup was taken
(82,412 bytes, with an archive of the now empty report volume). `alembic
downgrade base` exited 0 and left only `alembic_version`: no policy, function,
or trigger remained, and the worker's grants were gone, while the four roles
stayed. `alembic upgrade head` exited 0 and restored 18 tables, 13 of them with
row-level security, 16 policies, 5 functions, the two audit triggers, and the
worker's `SELECT` and `UPDATE` on `reports`. A schema dump taken after the round
trip was identical to the one taken before it (1,661 lines, no difference), and
`alembic current` and `alembic check` reported the head revision and no pending
change. `downgrade base` deletes all data, including every audit row: after the
round trip every table was empty except `retention_policy` (audit 24 months,
scan 12 months) and `alembic_version`. The five audit rows exist only in the
fresh backup, which was read back to confirm them.

**Production-mode start** (item 16). With `APP_ENV=production` and the
development values, the API process exited with status 1 and named three
problems: the outbox mail transport, the insecure cookie, and the non-HTTPS base
URL. With a minimal production environment the API started against the isolated
database: `/health/live` and `/health/ready` answered `200` with both checks
ok, and `/api/docs` and `/api/openapi.json` answered `404`. One Celery worker
started against an isolated broker and reported ready.
`backend/.env.development` was not read in production mode.

**Not verified in production.** A start in a production environment (TLS, real
SMTP, public DNS, beat, and the frontend production build); a backup or restore
in production, including the production backup role over TLS, a restore over a
database that holds data, a restore into another cluster, and the post-restore
check through the API; a purge of real data, a purge on the production report
volume, and a report file that cannot be removed; and a downgrade on a
production database.

**Security review item, open: the application role can write to
`alembic_version`** (item 26). Migration `0001` runs `GRANT SELECT, INSERT,
UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cybershield_app`; Alembic's
version table lives in `public` and is included, so the application role holds
those four rights on it. No application code writes to the table. The
observation was made during the downgrade rehearsal; no permission was changed,
and a review decides whether a later migration revokes it.

**Tests.** The seven backend test files that cover migrations, purge,
configuration, audit retention, redelivery, report storage, and the development
services were run on the same commit: 135 passed.

**Document checks.** The checks of Section 5.3 were re-run on the updated
documents. The counts in the links and secrets rows are that run's: 325 path
references, 284 of which resolve to a file, 31 shorthand, 10 noted, 0
unresolved, and 0 secret patterns; the 40 internal anchors, 46 routes, 40 rules,
and 97 settings are unchanged.

## 12. Addendum: completion of the remaining packages

This section was added on 2026-12-29, on top of commit `5e54985`. Sections 1 to
11 are historical and were not changed. Where they disagree with this section,
this section describes the current tree.

### 12.1 What changed

| Package | Result |
|---|---|
| PKG-3, organization deletion | A dialog in Settings → Organization calls the existing route. It states the consequences and asks for the slug and the password |
| PKG-4, notifications | Three routes, the bell, and a `critical_finding` notification, once for each assessment that is the first to report one |
| PKG-5, audit log | `GET /audit-logs` for administrators and owners, and a Settings view |
| PKG-6, containers | `backend/Dockerfile`, `frontend/Dockerfile`, `deploy/compose.yaml`, and `deploy/smoke_test.py` |
| PKG-7, readiness | The parts that need no approval are automated in the smoke test. `docs/runbook.md` Section 15 is the plan for the rest; none of it has been run |
| PKG-8, browser tests | Nine Playwright tests against the real console, API, worker, PostgreSQL, and Redis |
| Continuous integration | A migration round trip, a browser job, and a container job. They have not run on GitHub yet |

One defect was found by the browser tests and fixed: an assessment page that was
open while the assessment finished said "No findings" until it was reloaded.

**PKG-1 (audit retention) and PKG-2 (assessment retention) are not in this tree.**
They were reported as finished but uncommitted, and no branch of the repository
contains them. They were not written again, and migration number `0005` is left
free for them.

### 12.2 Items of Section 6

| Items | State now |
|---|---|
| 1, 2, 4, 6, 12 | Closed |
| 13 | Exercised end to end with a local stand-in for the website; not against a real one |
| 15 | Also restored into a second cluster with other passwords, with the check through the API. Not verified in production |
| 16 | A production-mode start of the whole Compose file, with beat, the frontend build, and a mail sink. TLS, a real mail server, and public DNS are not verified |
| 3 | Open: see PKG-1 and PKG-2 above |
| 5, 7, 8, 9, 10, 11, 14, 17, 18, 19, 20, 23 | Unchanged |
| 24 | Closed: `main` contains WP0 to WP12. The work of this section is not committed |
| 26 | Open. The fix is a migration, and it has to follow the missing `0005` |
| 27 (new) | Open: `pillow` 13.0.0 has CVE-2026-137940 and no fixed release exists. The vulnerable function, `ImageMath`, is called neither by the application nor by ReportLab. Both `pip-audit --strict` steps fail, so the backend job of CI will fail until a release is available or the owner accepts the advisory |

### 12.3 Results

Run on 2026-12-29 in a development container, against disposable databases.

| Check | Result |
|---|---|
| Backend suite, in four parallel parts | 1,847 passed (748, 379, 398, and 322), 0 failed |
| Frontend suite | 291 passed in 37 files |
| Browser suite | 9 passed |
| `ruff format --check`, `ruff check`, `mypy` | Clean; 126 source files typed |
| `npm run typecheck`, `npm run lint` | Clean |
| Migrations: bootstrap, upgrade, check, downgrade to base, upgrade | Passed; no pending change |
| Image builds and `deploy/smoke_test.py` | Built; 44 checks passed. The build stages used base images that also trust this container's outbound proxy; nothing else differed |
| `npm audit` | 0 vulnerabilities |
| `pip-audit --strict`, both files | **Failed**: item 27 |

Coverage was not measured in this run.

### 12.4 Two owner decisions, after the first commit of this section

Both were approved on 2026-12-29, after commit `397447e`.

- **Item 7, closed (WP11 D8(a)).** `POST /auth/change-password` allows five
  attempts per user and hour (`PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR`). A wrong
  current password writes the audit entry `auth.password_change_failed`.
- **Item 27, accepted.** Both `pip-audit --strict` steps of CI ignore
  CVE-2026-137940 and nothing else. The exception has to be removed when a fixed
  `pillow` release exists.

Results with both changes: 1,848 backend tests (748, 380, 398, and 322), 291
frontend tests, and 9 browser tests passed; `ruff` and `mypy` were clean, and
both `pip-audit` commands passed with one advisory ignored.

## 13. Addendum: the retention command

Added on 2026-12-29, on top of `f3d1148`. PKG-1 and PKG-2 were not available, and
the owner asked for them to be written again from the plan (`docs/01` §5.3).

**Item 3 of Section 6 and acceptance criterion 14 are met.**
`python -m app.cli retention run` removes assessments past
`SCAN_RETENTION_MONTHS` as the application role, marks expired challenges, and
purges audit entries past the stored policy as the retention role.
`docs/runbook.md` Section 8 describes it, and the `retention` service of
`deploy/compose.yaml` runs it. It needs no migration, so `0005` is still free.

| Check | Result |
|---|---|
| Backend suite | 1,860 passed (748, 380, 398, and 334); 12 of them are new, in `tests/scans/test_scan_retention.py` |
| Frontend suite | 291 passed |
| `ruff`, `mypy`, `eslint`, `tsc` | Clean |
| `deploy/smoke_test.py` on rebuilt images | 47 checks passed, 3 of them for retention |

The two tests of a run that overlaps a worker were confirmed to fail when the
row locks are removed.

Open:

- The command has not been run on real data. `docs/runbook.md` Section 15 has the
  rehearsal, and the operator has to schedule it.
- `docs/01` §5.3 also says that verification records follow the retention of
  their asset, but its description of the command does not include them. They are
  kept until the organization is purged.
- `findings.last_scan_id` has no index (`docs/04`). It would make the removal
  faster in a very large organization, and it needs a migration.
- Item 26 (`alembic_version`) no longer waits for another migration.

## 14. Addendum: Monitoring

Added on 2026-12-30, on top of `b300dcb`, because the owner asked for the
"coming soon" pages to be completed. This is the part of Phase 4 that needs no
outside service: scheduled assessments, the comparison with the assessment
before, and a notification when something changed. Migration `0005_asset_monitors`
adds one table and one function.

| Check | Result |
|---|---|
| Backend suite | 1,888 passed; 28 more than before, in `tests/monitoring/` and `tests/worker/test_monitors.py` |
| Frontend suite | 297 passed, 6 of them new |
| Browser tests | 10 passed, 1 of them new |
| `deploy/smoke_test.py` on rebuilt images | 48 checks passed; one shows beat and the worker starting a due assessment |
| `ruff`, `mypy`, `eslint`, `tsc` | Clean |

Open: Infrastructure (Phase 2) and the AI Security Analyst (Phase 3) were still
placeholders then (Section 15). Uptime checks and alerts by email are not part of this change.

## 15. Addendum: AI Security Analyst

Added on 2026-12-30, on top of the Monitoring change, for the same reason. This
is the part of Phase 3 that explains and orders findings (`docs/architecture.md`,
Section 7; `docs/security.md`, T15). Migration `0006_ai_analyses` adds one table,
and `anthropic` is a new backend dependency. It is off until the operator sets it
up (`docs/runbook.md`, Section 16).

| Check | Result |
|---|---|
| Backend suite | 1,924 passed; 36 more than before |
| Frontend suite | 303 passed, 6 of them new |
| Browser tests | 11 passed, 1 of them new |
| Migration round trip on an empty PostgreSQL 16 | Clean, and no difference from the models |
| `deploy/smoke_test.py` on rebuilt images | 51 checks passed; only `worker-ai` holds the API key |
| `ruff`, `mypy`, `eslint`, `tsc`, `pip-audit` | Clean, apart from the accepted `pillow` advisory |

Open:

- **No request has been made to the real AI service.** The tests run the real
  client library against a stand-in, and the browser test replaces the answer.
  The first real request needs the owner's credentials, and it is where the
  quality of the text can be judged.
- Free questions, a weekly summary, and advice inside the PDF report are not part
  of this change.

## 16. Addendum: Infrastructure

Added on 2026-12-30, on top of `279e159`, for the same reason. No page is a
placeholder any more. An assessment now records what it saw of the server of each
hostname (addresses, ports 80 and 443, certificate, TLS versions) among its
observations, and `GET /infrastructure` shows the latest record, what changed,
and the detected technologies. It makes no new connection to a target, and it
needs no migration.

| Check | Result |
|---|---|
| Backend suite | 1,933 passed; 9 more than before |
| Frontend suite | 304 passed |
| Browser tests | 12 passed, 1 of them new |
| `deploy/smoke_test.py` on rebuilt images | 51 checks passed |
| `ruff`, `mypy`, `eslint`, `tsc` | Clean |

Not included, and still Phase 2: ports other than 80 and 443, host scanners
(Nmap, Lynis, Trivy), and CVE data. Contacting other ports needs a way to prove
control of the server itself, not only of a hostname that points at it.
Assessments that ran before this change have no record of the server.

## 17. Addendum: the last open items

Added on 2026-12-31, on top of `dd0b037`.

- Migration `0007_least_privilege_and_index` closes item 26 of Section 6: the
  application role has no right on `alembic_version`. It also adds the index on
  `findings.last_scan_id` that Section 13 lists as open.
- `./start.sh` starts and stops the development environment in one terminal. The
  development services no longer start a second Redis server on the same data, or
  stop another program that has the recorded process id after a restart.
- The notice on the findings pages no longer promises CVE data in a later phase.

| Check | Result |
|---|---|
| Backend suite | 1,935 passed, 2 of them new |
| Frontend suite | 304 passed |
| Browser tests | 12 passed |
| Migration round trip on an empty PostgreSQL 16 | Clean, and no difference from the models |
| `deploy/smoke_test.py` on rebuilt images | 51 checks passed |
| `start.sh`, run twice in a copy of the repository | Ready, healthy, and stopped without leftovers |
| `ruff`, `mypy`, `eslint`, `tsc` | Clean |

**What is left needs the owner**, not code: a server and a domain for production
with the rehearsals of `docs/runbook.md` Section 15, a backup schedule, and
credentials for the AI service. Parts of the later roadmap phases that this
delivery does not include: CVE data, server scanning, invitations, MFA, and
alerts by email.
