# Contributing

Thanks for helping. The project goal is small: a correct, auditable, **zero-dependency** Web Push sender.

- Requires Node.js 20 or newer. Run `npm test` (uses `node:test`; no install step is needed).
- Do not add runtime or dev dependencies; use `node:` built-ins only.
- Behaviour changes need a test. Encryption changes must keep the RFC 8291 Appendix A vector test passing.
- Keep `src/index.d.ts` and the JSDoc in `src/index.mjs` in sync, and add a line to `CHANGELOG.md`.
- Open an issue before large changes. Report security problems privately, see `SECURITY.md`.
