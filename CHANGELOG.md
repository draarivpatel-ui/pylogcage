# Changelog

All notable changes to this project are listed here. Versions follow Semantic Versioning.

## [1.2.0] - 2026-12-28

### Added

- `pylogcage record` cleans JSON Lines from standard input. It knows the fields, so the value of a field such as `password` is redacted whatever it looks like. A line that is not valid JSON is cleaned as plain text, counted, and ends the command with exit code 1. Contributed by [@Pybsama](https://github.com/Pybsama) in [#22](https://github.com/draarivpatel-ui/pylogcage/pull/22).

## [1.1.4] - 2026-12-28

### Security

- In 1.1.3 and earlier, a part of a `Bearer` or `Basic` token could stay readable when the token holds other signs without a space. Now the rest of the token is redacted too, up to the next blank, quote, bracket, backslash, `<` or `>` (not the `>` of `->`). What follows one of these signs stays readable, and so does a field such as `,user=bob`, `,client_ip=::1`, `,user=""` or `,http2_stream=5`. Some other fields are redacted with the token, for example `,sha256=abc` or `,port=:8080`. The README says which fields stay. Update to 1.1.4. Look again at logs that an earlier version cleaned, and replace each token that is still partly readable. Cleaning such a log again does not remove what was left behind `[REDACTED]`.

## [1.1.3] - 2026-12-26

### Fixed

- `LogCageFilter(name="app")` now follows the logger hierarchy. It accepts `app` and `app.worker`, but not `apple` or unrelated loggers.
- `LogCage.logging_filter`, `json_formatter` and `text_formatter` now declare their actual `logging.Filter` and `logging.Formatter` return types.

## [1.1.2] - 2026-12-24

### Security

In these cases a secret could stay readable. Look again at logs that hold one of them, and replace the secret:

- An `Authorization` header with the credential in quotes behind the scheme, for example `Authorization: Token "..."`, or in brackets behind `Bearer`.
- A `Bearer` or `Basic` token that holds a sign such as `|`, for example `Bearer 12|...` as Laravel Sanctum makes them.
- An `Authorization` header with a name in front of the credential, for example `Authorization: Token user: ...`. Only the name was redacted.
- `Digest` parameters over more than one line, when the next line starts with a blank.
- An unquoted value that goes on behind a bracket, for example `password=ab]cd`.
- A key name as the value of another one: `token: password: ...`.
- A value in quotes on the line below its name, when the line break is written out as `\n`.
- Text that is percent-encoded, for example an address inside another address: `?next=https%3A%2F%2Fa.test%2F%3Ftoken%3D...`.

### Changed

- The detectors of 1.1.1 are unchanged. The new ones run beside them and only add redactions.
- Lines that hold a secret take two to three times as long as before. Other lines take about 1.3 times as long.
- `redact_secrets` with the default replacement changes nothing in a text that it redacted before.
- `Authorization: [...]` gives `Authorization: [REDACTED]`, without a doubled bracket.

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
