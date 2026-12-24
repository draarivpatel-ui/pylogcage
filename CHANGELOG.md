# Changelog

All notable changes to this project are listed here. Versions follow Semantic Versioning.

## [1.1.1] - 2026-12-24

First release on PyPI.

### Security

- Secrets behind terminal codes, inside coloured text, or next to a line break or colour code that is written out in JSON text are now redacted. In 1.1.0 some of them stayed readable. The limits are in the README.
- Two matches that overlap in part no longer leave a piece of the secret behind.

### Changed

- The README shows the PyPI install command, and the source download holds this changelog and the security policy.

## [1.1.0] - 2026-12-23

### Security

- Redact secrets in more quoted forms, headers and structured fields.
- Redact secret keys that have a prefix in their name.
