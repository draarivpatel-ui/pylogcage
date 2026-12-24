# Changelog

All notable changes to this project are listed here. Versions follow Semantic Versioning.

## Unreleased

### Security

In these cases a secret could stay readable. Look again at logs that hold one of them, and replace the secret:

- An `Authorization` header with the credential in quotes behind the scheme, for example `Authorization: Token "..."`, or in brackets behind `Bearer`.
- A `Bearer` or `Basic` token that holds a sign such as `|`, for example `Bearer 12|...` as Laravel Sanctum makes them. Only the part in front of the sign was redacted.
- An `Authorization` header with a name in front of the credential, for example `Authorization: Token user: ...`. The name was redacted instead.
- An unquoted value that holds or starts with a bracket, for example `password=ab]cd`. The rest behind the bracket stayed.
- A key name as the value of another one: `token: password: ...`.
- A value on the line below its name where the line break is written out as `\n`, `Digest` parameters over more than one line, and a terminal code that is cut off right in front of `:` or `=`.
- Text that is percent-encoded, for example an address inside another address: `?next=https%3A%2F%2Fa.test%2F%3Ftoken%3D...`.

### Changed

- `Authorization: [...]` gives `Authorization: [REDACTED]`, without a doubled bracket. A second pass, as with the filter and the formatter together, no longer doubles it either.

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
