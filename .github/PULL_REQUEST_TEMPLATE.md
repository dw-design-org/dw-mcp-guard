## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #... -->

## Engineering & Security Checklist

- [ ] Zero third-party dependencies (`dw_mcp_guard` uses Python `>= 3.11` standard library only, `python3 -I` compatible).
- [ ] Library remains deployment-neutral (zero hardcoded site/environment names or verbs).
- [ ] All unit & end-to-end tests pass locally (`python3 -W error::SyntaxWarning -m unittest discover -s tests -v`).
- [ ] Documentation (`README.md`, `docs/`, `SECURITY.md`) stays accurate (no Mermaid fences in `README.md`).
- [ ] No secrets, tokens, or private infrastructure details appear in diffs, tests, or assets.
