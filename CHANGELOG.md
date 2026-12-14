# Changelog

This project uses [Semantic Versioning](https://semver.org).

## 1.0.0 - 2026-12-14

### Added

- Balance, add money through a signed bank webhook, transfers between users, history.
- Sign-up page, health checks, security headers, sign-in rate limit.
- Merchant dashboard.
- Tests, CI, Docker images.

### Changed

- Sign-in no longer creates an account. Use the sign-up page.
- Next.js 16, React 19, Turborepo 2.

### Removed

- The unused `store` and `eslint-config` packages and the starter files.

### Fixed

- Fallback secrets `"secret"` for sessions.
- The production build failed.

## 0.1.0

User and merchant sign-in.
