# CSPKit Design Notes

## Boundary

CSPKit handles Content-Security-Policy text only. It does not make network requests, parse HTTP messages, or emulate browser enforcement. The narrow boundary keeps the package reusable in MoonBit libraries, CLIs, wasm gateways, and static site tooling.

## Data Model

- `Directive` stores a normalized directive name, ordered values, and original order.
- `Policy` stores directives in source order.
- `Finding` stores a code, severity, optional directive name, and message.
- `PolicyDiff` records added, removed, and changed directives.

All parsing functions return `Result` instead of aborting.

## Parsing

The parser splits directives by semicolon and splits values by ASCII whitespace. Directive names are normalized to lowercase and limited to ASCII letters, digits, and hyphen. Values must be visible ASCII because CSP source expressions are protocol tokens rather than free-form prose.

## Audit Rules

The first version focuses on high-signal checks:

- missing `default-src`;
- missing `object-src`, `base-uri`, and `frame-ancestors`;
- duplicate directives;
- wildcard sources;
- `unsafe-inline`;
- `unsafe-eval` and `wasm-unsafe-eval`;
- risky `data:` in script/object/default contexts;
- plain HTTP sources;
- mixed `'none'` with other source expressions;
- nonce/hash source expressions as informational findings.

## Diff Rules

`diff_policy` compares directives by name. A directive is:

- added when only present in the new policy;
- removed when only present in the old policy;
- changed when both exist but ordered source values differ.
