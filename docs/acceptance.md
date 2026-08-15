# Acceptance Checklist

- MoonBit is the primary implementation language.
- Core library is in `cspkit.mbt`.
- Runnable example is in `cmd/main`.
- Blackbox tests are in `cspkit_test.mbt`.
- Whitebox tests are in `cspkit_wbtest.mbt`.
- README explains purpose, usage, supported scope, unsupported scope, tests, Mooncakes package name, and license.
- Research notes document Mooncakes keyword checks and differentiation.
- Testing record documents local check, build, test, and example output.
- Development record documents work items, commit traceability, and future PR workflow.
- Release record documents the 0.1.0 release checklist and Mooncakes commands.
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
