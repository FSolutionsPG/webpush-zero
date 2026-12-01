# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
[private vulnerability reporting](../../security/advisories/new) (the "Security" tab of this repository,
then "Report a vulnerability"). You will get an acknowledgement as soon as possible, and a fix and
coordinated disclosure once the report is confirmed.

## Supported versions

Only the latest released minor version receives security fixes.

## Scope notes

This library encrypts payloads and signs VAPID tokens. Keep your VAPID private key out of version
control and out of client code. See the "Security notes" section of the README for endpoint (SSRF) guidance.
