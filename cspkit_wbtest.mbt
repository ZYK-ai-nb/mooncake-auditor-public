///|
test "split whitespace collapses mixed separators" {
  let tokens = split_ws("default-src\t'self'\nhttps:")
  inspect(tokens.length(), content="3")
  inspect(tokens[0], content="default-src")
  inspect(tokens[2], content="https:")
}

///|
test "directive parser keeps original source value case" {
  let directive = parse_directive("SCRIPT-SRC 'Nonce-AbC' HTTPS:", 0).unwrap()
  inspect(directive.name, content="script-src")
  inspect(directive.values.join(" "), content="'Nonce-AbC' HTTPS:")
}

///|
test "value lookup is ascii case insensitive" {
  let directive = parse_directive("script-src 'Unsafe-Inline'", 0).unwrap()
  assert_true(directive.contains("'unsafe-inline'"))
}

///|
test "directive name validation accepts hyphen only as punctuation" {
  assert_true(normalize_directive_name("script-src").unwrap() == "script-src")
  assert_true(normalize_directive_name("script_src") is Err(_))
}
