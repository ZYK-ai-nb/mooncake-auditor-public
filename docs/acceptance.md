# Acceptance Checklist

- MoonBit is the primary implementation language.
- Core library is in `cspkit.mbt`.
- Runnable example is in `cmd/main`.
- Blackbox tests are in `cspkit_test.mbt`.
- Whitebox tests are in `cspkit_wbtest.mbt`.
- README explains purpose, usage, supported scope, unsupported scope, tests, Mooncakes package name, and license.
- Research notes document Mooncakes keyword checks and differentiation.
- GitHub Actions CI runs check, build, test, and example smoke test.
- `moon.mod` contains Mooncakes metadata.
- Third-party notice confirms no vendored source code or source-unknown assets.

Final local verification commands:

```bash
moon check
moon build
moon test
moon run cmd/main
moon login
moon publish --dry-run
```
