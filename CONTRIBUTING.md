# Contributing to MaskPaste

Thanks for helping make MaskPaste safer and more useful!

## Principles

1. **Zero runtime dependencies.** Keep `dependencies` in `package.json` empty.
2. **Zero network & zero persistence.** Never introduce external fonts, CDNs, analytics, `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
3. **Pure engine.** Keep `src/engine/` completely DOM-free so it stays reusable for a future CLI.
4. **Never commit real secrets (or live-looking test literals).** In tests and examples, construct fake secret tokens dynamically (e.g. `['sk', 'proj', 'Demo...'].join('-')`) so static secret scanners and GitHub Push Protection never flag them.

## Adding a Detection Rule

1. Open `src/engine/rules.ts` and add a `RuleDefinition` entry to `BUILT_IN_RULES`.
   - Use a ReDoS-safe regular expression (avoid nested quantifiers like `(a+)+`).
   - Prefer `captureGroup` or `captureGroups` when preserving structural prefixes such as `Authorization: Bearer ` or `PASSWORD=`.
   - Set an appropriate `priority` (100 = PEM, 90 = provider keys, 85 = JWT, 75 = URLs, 70 = headers/cURL, 55 = `.env`/JSON/YAML, 40 = PII/network).
2. Add both positive and negative test cases in `src/engine/__tests__/rules.test.ts`.
3. Run verification:
   ```bash
   npm run typecheck
   npm test
   npm run build
   ```

## Pull Request Checklist

- [ ] `npm run typecheck` passes with zero errors
- [ ] `npm test` passes (all new rules covered with tests)
- [ ] `npm run build` succeeds and preserves strict CSP `connect-src 'none'`
- [ ] No new runtime dependencies or external URLs introduced
