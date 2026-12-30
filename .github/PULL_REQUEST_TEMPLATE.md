## Summary
<!-- Describe what this PR changes and why -->

## Checklist
- [ ] Zero runtime dependencies preserved (`dependencies: {}` in `package.json`)
- [ ] Zero network requests and zero web storage (`localStorage` / `sessionStorage` / cookies)
- [ ] Test & example secrets are constructed dynamically (safe from GitHub Push Protection)
- [ ] `npm run typecheck` passes
- [ ] `npm test` passes (new rules include positive and negative tests)
- [ ] `npm run build` passes and preserves strict CSP `connect-src 'none'`
