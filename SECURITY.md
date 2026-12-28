# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to the repository maintainer via GitHub Private Vulnerability Reporting on [NirussVn0/cairndrive](https://github.com/NirussVn0/cairndrive/security/advisories/new) instead of opening a public issue.

When reporting an issue, include:

- The output of `cairndrive --version`
- Your Linux distribution and architecture
- Clear reproduction steps or a minimal proof of concept
- Affected components (OAuth handling, FUSE mount, encrypted repository, local dashboard, or installer)

**Never** attach real Google OAuth client secrets, refresh tokens, `config.toml` files containing secrets, backup passwords, personal file names, or live Drive data.
