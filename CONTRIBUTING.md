# Contributing to OWASP-js

Contributions are welcome. Keep changes focused and include tests and documentation where they
matter.

## Development

Requires Bun 1.4 or later.

```bash
bun install
bun run check
bun test
bun run build
```

- Keep test coverage at 100%.
- Do not add runtime dependencies without discussing it first.
- Use the release workflow for publishing; do not run `npm publish` locally.

## Pull requests

- Open an issue before starting a large change.
- Include tests for behavior changes and update the README or docs when usage changes.
- Keep pull requests small enough to review.

## Security

Do not open a public issue for a vulnerability. Report it privately through
[GitHub Security Advisories](https://github.com/quinnturner/owasp-js/security/advisories/new) or
see [SECURITY.md](https://github.com/quinnturner/owasp-js/blob/main/SECURITY.md).

## Code of Conduct

This project follows the
[OWASP Code of Conduct](https://owasp.org/www-policy/operational/code-of-conduct).
