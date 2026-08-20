///|
test "classify source expression keywords" {
  let self_source = @cspkit.classify_source_expression("'self'")
  let none_source = @cspkit.classify_source_expression("'none'")
  let inline_source = @cspkit.classify_source_expression("'unsafe-inline'")
  inspect(self_source.kind.name(), content="self")
  inspect(none_source.trust.name(), content="blocks-all")
  inspect(inline_source.trust.name(), content="dangerous")
  assert_true(inline_source.is_keyword())
}

///|
test "classify nonce and hash sources" {
  let nonce = @cspkit.classify_source_expression("'nonce-demo'")
  let hash = @cspkit.classify_source_expression("'sha256-demo'")
  inspect(nonce.kind.name(), content="nonce")
  inspect(hash.kind.name(), content="sha256")
  assert_true(nonce.is_cryptographic())
  assert_true(hash.is_cryptographic())
}

///|
test "classify scheme and host sources" {
  let https = @cspkit.classify_source_expression("https:")
  let http = @cspkit.classify_source_expression(
    "http://cdn.service.local/app.js",
  )
  let host = @cspkit.classify_source_expression(
    "https://assets.service.local:443/img/",
  )
  inspect(https.kind.name(), content="https-scheme")
  assert_true(http.uses_plain_http())
  assert_true(host.is_host_with_path())
  assert_true(host.has_port())
}

///|
test "directive source expression helpers" {
  let policy = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self' 'nonce-demo' https://cdn.service.local",
  ).unwrap()
  let script = policy.directive("script-src").unwrap()
  inspect(script.source_expressions().length(), content="3")
  inspect(script.cryptographic_sources().length(), content="1")
  inspect(script.network_sources().length(), content="1")
  assert_true(script.has_cryptographic_source())
}

///|
test "policy source inventory helpers" {
  let policy = @cspkit.parse_policy(
    "default-src 'self'; script-src * 'unsafe-eval'; img-src data:",
  ).unwrap()
  inspect(policy.all_sources().length(), content="4")
  assert_true(policy.allows_any_origin())
  assert_true(policy.uses_plain_http() == false)
  inspect(policy.dangerous_sources().length(), content="3")
}

///|
test "known directive catalog recognizes core directives" {
  assert_true(@cspkit.is_known_directive_name("script-src"))
  assert_true(@cspkit.is_known_directive_name("frame-ancestors"))
  assert_true(!@cspkit.is_known_directive_name("script_source"))
  inspect(@cspkit.directive_category("script-src").name(), content="fetch")
  inspect(@cspkit.directive_category("report-to").name(), content="reporting")
}

///|
test "directive spec exposes fallback metadata" {
  let script_spec = @cspkit.directive_spec("script-src").unwrap()
  let frame_spec = @cspkit.directive_spec("frame-src").unwrap()
  inspect(script_spec.fallback.unwrap(), content="default-src")
  inspect(frame_spec.fallback.unwrap(), content="child-src")
  assert_true(script_spec.is_fetch())
  assert_true(frame_spec.has_fallback())
}

///|
test "directive catalog groups directives" {
  inspect(@cspkit.fetch_directive_names().length() > 10, content="true")
  inspect(@cspkit.navigation_directive_names().length(), content="3")
  inspect(@cspkit.reporting_directive_names().length(), content="2")
  inspect(@cspkit.deprecated_directive_names().length(), content="5")
  inspect(@cspkit.hardening_directive_names().length(), content="6")
}

///|
test "policy catalog summary counts unknown and deprecated directives" {
  let policy = @cspkit.parse_policy(
    "default-src 'self'; plugin-types application/pdf; made-up-src 'self'",
  ).unwrap()
  inspect(policy.unknown_directives().length(), content="1")
  inspect(policy.deprecated_directives().length(), content="1")
  assert_true(policy.directive_catalog_summary().length() > 20)
}

///|
test "severity counts split findings" {
  let policy = @cspkit.parse_policy("script-src 'unsafe-inline'").unwrap()
  let counts = policy.severity_counts()
  assert_true(counts.high > 0)
  assert_true(counts.warning > 0)
  inspect(counts.total, content="\{policy.audit().length()}")
  assert_true(counts.blocking() == counts.high)
}

///|
test "directive coverage reports missing baseline" {
  let policy = @cspkit.parse_policy("script-src 'self'").unwrap()
  let coverage = policy.directive_coverage()
  inspect(coverage.required, content="4")
  assert_true(!coverage.is_complete())
  assert_true(coverage.missing.length() > 0)
  assert_true(coverage.summary().length() > 10)
}

///|
test "source counts report dangerous source mix" {
  let policy = @cspkit.parse_policy(
    "default-src *; script-src 'unsafe-eval'; img-src http://img.service.local data:",
  ).unwrap()
  let counts = policy.source_counts()
  assert_true(counts.dangerous >= 3)
  assert_true(counts.network >= 2)
  assert_true(counts.has_severe_source_risk())
  assert_true(counts.summary().length() > 10)
}

///|
test "policy score grades strict policy higher than risky policy" {
  let strict_policy = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self' 'nonce-demo'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests",
  ).unwrap()
  let risky_policy = @cspkit.parse_policy(
    "script-src * 'unsafe-inline' 'unsafe-eval' http://cdn.service.local",
  ).unwrap()
  let strict_score = strict_policy.score()
  let risky_score = risky_policy.score()
  assert_true(strict_score.final_score > risky_score.final_score)
  inspect(risky_score.is_blocked(), content="true")
}

///|
test "policy recommendations include baseline and source fixes" {
  let policy = @cspkit.parse_policy(
    "script-src * 'unsafe-inline' http://cdn.service.local",
  ).unwrap()
  let items = policy.hardening_recommendations()
  assert_true(items.any(item => item.code == "add-default-src"))
  assert_true(items.any(item => item.code == "replace-wildcard"))
  assert_true(items.any(item => item.code == "replace-http"))
  assert_true(@cspkit.recommendation_weight_total(items) > 0)
}

///|
test "recommendations can be filtered by priority" {
  let policy = @cspkit.parse_policy("script-src * 'unsafe-eval'").unwrap()
  let items = policy.hardening_recommendations()
  let critical = @cspkit.recommendations_by_priority(
    items,
    @cspkit.PriorityCritical,
  )
  assert_true(critical.length() >= 2)
  assert_true(policy.recommendation_summary().length() > 10)
}

///|
test "text and markdown reports contain score sections" {
  let policy = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self' 'nonce-demo'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  ).unwrap()
  let text = policy.audit_text_report()
  let markdown = policy.audit_markdown_report()
  assert_true(text.length() > 40)
  assert_true(markdown.length() > 40)
  assert_true(policy.score().text_report().length() > 20)
}

///|
test "json report contains directives and findings" {
  let policy = @cspkit.parse_policy(
    "default-src *; script-src 'unsafe-inline'; object-src 'none'",
  ).unwrap()
  let json = policy.audit_json_report()
  assert_true(json.length() > 40)
  assert_true(policy.report(@cspkit.ReportJson).length() == json.length())
  assert_true(policy.report(@cspkit.ReportText).length() > 20)
}

///|
test "json report escapes quoted source values" {
  let policy = @cspkit.parse_policy("script-src \"quoted-source\"").unwrap()
  let directive = policy.directive("script-src").unwrap()
  assert_true(
    directive.json_line() ==
    "{\"name\":\"script-src\",\"values\":\"\\\"quoted-source\\\"\",\"order\":0}",
  )
}

///|
test "diff reports summarize changes" {
  let before = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self'; object-src 'none'",
  ).unwrap()
  let after = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self' 'nonce-demo'; object-src 'none'; base-uri 'self'",
  ).unwrap()
  let diff = @cspkit.diff_policy(before, after)
  inspect(diff.added.length(), content="1")
  inspect(diff.changed.length(), content="1")
  assert_true(diff.text_report().length() > 20)
  assert_true(diff.markdown_report().length() > 20)
}

///|
test "templates parse and expose catalog summary" {
  inspect(@cspkit.all_policy_templates().length() >= 20, content="true")
  inspect(
    @cspkit.valid_policy_templates().length(),
    content="\{@cspkit.all_policy_templates().length()}",
  )
  assert_true(@cspkit.template_catalog_summary().length() > 20)
  assert_true(@cspkit.template_scoreboard().length() > 20)
}

///|
test "template lookup finds production profiles" {
  let template = @cspkit.policy_template_by_name("production-spa").unwrap()
  inspect(template.name, content="production-spa")
  assert_true(template.header.length() > 80)
  assert_true(template.parse() is Ok(_))
  assert_true(template.audit_text_report().length() > 40)
}

///|
test "template comparison produces policy diff" {
  let diff = @cspkit.compare_policy_templates(
    "strict-static-site", "production-spa",
  ).unwrap()
  assert_true(diff.added.length() > 0 || diff.changed.length() > 0)
  assert_true(diff.change_summary().length() > 20)
}

///|
test "safest and riskiest templates are available" {
  let safest = @cspkit.safest_policy_template().unwrap()
  let riskiest = @cspkit.riskiest_policy_template().unwrap()
  assert_true(
    safest.score().unwrap().final_score >= riskiest.score().unwrap().final_score,
  )
  assert_true(@cspkit.templates_with_high_findings().length() > 0)
  assert_true(@cspkit.templates_without_high_findings().length() > 0)
}

///|
test "audit rule catalog groups rule metadata" {
  inspect(@cspkit.extended_audit_rule_specs().length() > 40, content="true")
  inspect(
    @cspkit.audit_rules_by_severity(@cspkit.High).length() > 0,
    content="true",
  )
  inspect(
    @cspkit.audit_rules_by_category(@cspkit.RuleScript).length() > 0,
    content="true",
  )
  assert_true(@cspkit.audit_rule_catalog_summary().length() > 20)
}

///|
test "finding can resolve remediation metadata" {
  let policy = @cspkit.parse_policy("script-src 'unsafe-inline'").unwrap()
  let finding = policy.audit().filter(item => item.code == "unsafe-inline")[0]
  inspect(
    finding.remediation(),
    content="Use nonces or hashes and remove unsafe-inline.",
  )
  assert_true(finding.rationale().length() > 20)
  assert_true(policy.finding_remediation_report().length() > 20)
}

///|
test "source scheme tail helper returns portion after colon" {
  inspect(
    @cspkit.source_scheme_tail("https://assets.service.local"),
    content="//assets.service.local",
  )
  inspect(@cspkit.source_scheme_tail("data:"), content="")
  inspect(@cspkit.source_scheme_tail("'self'"), content="")
}
