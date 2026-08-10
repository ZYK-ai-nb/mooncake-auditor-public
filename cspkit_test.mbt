///|
test "parse policy and round trip normalized directive names" {
  let policy = @cspkit.parse_policy(
    "Default-Src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'",
  ).unwrap()
  inspect(policy.directives.length(), content="3")
  inspect(policy.directives[0].name, content="default-src")
  inspect(policy.directives[1].values.length(), content="2")
  inspect(
    policy.to_header(),
    content="default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'",
  )
}

///|
test "query directive and effective fallback" {
  let policy = @cspkit.parse_policy("default-src 'none'; img-src https: data:").unwrap()
  assert_true(policy.contains("DEFAULT-SRC"))
  match policy.effective_sources("script-src") {
    Some(values) => inspect(values.join(" "), content="'none'")
    None => abort("expected default-src fallback")
  }
  match policy.effective_sources("img-src") {
    Some(values) => inspect(values.join(" "), content="https: data:")
    None => abort("expected img-src")
  }
}

///|
test "audit reports high risk script patterns" {
  let policy = @cspkit.parse_policy(
    "default-src *; script-src 'unsafe-inline' 'unsafe-eval' data: http://cdn.example",
  ).unwrap()
  let findings = policy.audit()
  inspect(policy.blocking_findings().length(), content="4")
  assert_true(findings.any(f => f.code == "wildcard-source"))
  assert_true(findings.any(f => f.code == "unsafe-inline"))
  assert_true(findings.any(f => f.code == "unsafe-eval"))
  assert_true(findings.any(f => f.code == "data-source-sensitive-context"))
}

///|
test "audit recommends baseline hardening directives" {
  let policy = @cspkit.parse_policy("script-src 'self'").unwrap()
  let findings = policy.audit()
  assert_true(findings.any(f => f.code == "missing-default-src"))
  assert_true(findings.any(f => f.code == "missing-object-src"))
  assert_true(findings.any(f => f.code == "missing-base-uri"))
  assert_true(findings.any(f => f.code == "missing-frame-ancestors"))
}

///|
test "duplicate directive is reported" {
  let policy = @cspkit.parse_policy("default-src 'self'; default-src 'none'").unwrap()
  let findings = policy.audit()
  assert_true(findings.any(f => f.code == "duplicate-directive"))
  inspect(policy.directives_named("default-src").length(), content="2")
}

///|
test "none mixed with other sources is suspicious" {
  let policy = @cspkit.parse_policy("default-src 'none' https:").unwrap()
  let findings = policy.audit()
  assert_true(findings.any(f => f.code == "none-with-other-sources"))
}

///|
test "diff policy detects added removed and changed directives" {
  let before = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self'; img-src https:",
  ).unwrap()
  let after = @cspkit.parse_policy(
    "default-src 'self'; script-src 'self' 'nonce-a'; object-src 'none'",
  ).unwrap()
  let diff = @cspkit.diff_policy(before, after)
  inspect(diff.added.length(), content="1")
  inspect(diff.removed.length(), content="1")
  inspect(diff.changed.length(), content="1")
  inspect(diff.changed[0].name, content="script-src")
}

///|
test "invalid policy inputs return errors" {
  assert_true(@cspkit.parse_policy("") is Err(_))
  assert_true(@cspkit.parse_policy("script@src 'self'") is Err(_))
  assert_true(
    @cspkit.parse_policy("script-src value with\u{7}control") is Err(_),
  )
}
