# MaskPaste

**Zero-install, offline-only browser secret redactor & restorer — enforced by strict CSP `connect-src 'none'`.**

Paste logs, `cURL` commands, `.env` configs, JSON, or YAML before sending them to ChatGPT, Claude, or Gemini. MaskPaste replaces secrets with deterministic placeholders (`[REDACTED_JWT_1]`, `[REDACTED_OPENAI_KEY_1]`) **100% in browser RAM**. When the AI replies, paste the response into the **Restore** tab to swap your original values back locally.

[![CI](https://github.com/Denowen/maskpaste/actions/workflows/ci.yml/badge.svg)](https://github.com/Denowen/maskpaste/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Runtime Dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-10b981.svg)](package.json)
[![CSP connect-src 'none'](https://img.shields.io/badge/CSP-connect--src%20'none'-0ea5e9.svg)](#verify-the-zero-network-guarantee-yourself)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6.svg)](tsconfig.json)

**Live Demo:** [denowen.github.io/maskpaste](https://denowen.github.io/maskpaste/)

![MaskPaste Interface](docs/screenshot.png)

---

## How It Works

```text
  Raw log / cURL / .env          [1. Redact Tab]            AI Chat (Cloud)
  (JWT, API keys, DB pass)  ──►  Deterministic scan    ──►  Receives safe
                                 + human review table       [REDACTED_JWT_1]
                                         │
                                  In-memory Vault
                                  (RAM only, no disk)
                                         │
  Original values restored  ◄──  [2. Restore Tab]      ◄──  AI reply containing
  (longest-first, 1-pass)        Local-only swap            [REDACTED_JWT_1]
```

Identical secrets map to the **same placeholder** across lines and pastes within a session so the AI understands structural consistency (e.g. a JWT reused in both a header and a JSON payload).

---

## Key Features

- **Zero runtime dependencies** — pure TypeScript + Vite static bundle with system fonts and inline SVG icons (no CDNs, no analytics, no telemetry).
- **Strict CSP enforcement** — production builds inject:
  ```text
  default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'self'; object-src 'none';
  ```
- **RAM-only session vault** — zero writes to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. Refreshing the tab or clicking **Clear Session** wipes everything instantly.
- **Interactive human review** — inspect every detected match with rule name, `L:C` location, masked preview + peek eye toggle, one-click exclude for false positives, and **Exclude all ×N** for repeated values.
- **Custom secrets & regex rules** — add literal internal strings inline, or define/import/export custom regex rules as JSON.
- **Optional high-entropy scanner** — Shannon entropy detection (`H >= 4.3`) for catching unknown opaque tokens while filtering UUIDs, 40-char git SHAs, file paths, and kebab/snake identifiers.
- **Safe single-pass restoration** — sorts vault keys longest-first (preventing `[REDACTED_JWT_1]` vs `[REDACTED_JWT_10]` collisions), avoids double-replacement, and warns about unknown placeholders altered by the AI.
- **Built-in Security Proof modal** — click the top `Network: 0 · CSP connect-src 'none'` badge to audit live storage counts, inspect the active CSP policy, and run a live `fetch('https://example.com')` test to watch the browser block it.

---

## Supported Secret Categories

| Category | Examples |
| :--- | :--- |
| **Private Keys** | RSA, EC, DSA, OpenSSH, PGP, Encrypted PEM blocks |
| **Provider API Keys** | OpenAI (`sk-`, `sk-proj-`), Anthropic (`sk-ant-`), GitHub (`ghp_`, `github_pat_`), GitLab (`glpat-`), AWS (`AKIA`/`ASIA` + secret key), Google (`AIza`), Stripe (`sk_live_`, `rk_test_`, `whsec_`), Slack (`xoxb-` + webhook), Hugging Face (`hf_`), npm (`npm_`), PyPI (`pypi-`), SendGrid (`SG.`), Twilio (`SK`), Discord webhook, Supabase (`sbp_`), Linear (`lin_api_`), DigitalOcean (`dop_v1_`), Groq (`gsk_`), xAI (`xai-`), Perplexity (`pplx-`), Resend (`re_`), Vercel (`vcp_`), Azure (`AccountKey=` / `SharedAccessKey=`) |
| **JWTs** | Standard three-segment `eyJ...` JSON Web Tokens |
| **Auth & cURL** | Plain & JSON `Authorization` (`Bearer`, `Basic`, `Token`), `X-API-Key` / `X-Auth-Token` / `X-Amz-Security-Token`, `Cookie` / `Set-Cookie`, cURL `-u`/`--user` & `-b`/`--cookie` |
| **DB & URLs** | PostgreSQL, MySQL, MariaDB, MongoDB, Redis (`:pass@host`), AMQP, MSSQL passwords, and secret URL query parameters |
| **Structured Configs** | `.env` (quoted/unquoted/`export`), JSON fields, and YAML keys (underscore & hyphenated) matching `SECRET`, `TOKEN`, `API_KEY`, `PASSWORD`, `CLIENT_SECRET`, etc. (auto-skips placeholders like `changeme`, `${VAR}`, and benign metadata keys like `*_url`, `*_length`, `*_name`, `*_ttl`) |
| **Emails** | Email addresses (independent toggle; skips `git@`) |
| **Private IPs** | RFC1918 private IPv4 (`10.x`, `172.16–31.x`, `192.168.x`; independent toggle) |
| **High Entropy *(opt-in)*** | Unknown tokens ≥ 20 chars with Shannon entropy ≥ 4.3 and ≥ 3 character classes |

---

## Verify the Zero-Network Guarantee Yourself

1. Open the deployed site (or run `npm run build && npm run preview`).
2. Open browser **DevTools → Network** tab — verify **0 outbound requests** while pasting, redacting, and restoring.
3. Open **DevTools → Application → Storage** — verify `localStorage`, `sessionStorage`, `Cookies`, and `IndexedDB` are completely empty.
4. Click the green **`Network: 0 · CSP connect-src 'none' · RAM Only`** badge in the header and click **Test CSP Block** to watch the browser refuse `fetch('https://example.com')`.

---

## Quick Start

```bash
git clone https://github.com/Denowen/maskpaste.git
cd maskpaste
npm install
npm run dev
```

### Scripts

| Command | Description |
| :--- | :--- |
| `npm run dev` | Start Vite dev server |
| `npm run typecheck` | Run strict TypeScript check (`tsc --noEmit`) |
| `npm test` | Run Vitest unit test suite (75+ tests) |
| `npm run build` | Typecheck and build strict-CSP production bundle to `dist/` |
| `npm run preview` | Preview the production `dist/` bundle locally |

---

## Deploying to GitHub Pages

This repo includes [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml).

1. Push the repository to GitHub on branch `main`.
2. Go to **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions**.
3. Every push to `main` automatically runs checks and deploys `dist/` to `https://<username>.github.io/<repo>/`.

---

## Security Disclaimer

Deterministic regex and entropy scanning **cannot guarantee** catching every possible secret format (especially short, domain-specific, or encoded credentials). Always review the redacted output before pasting into any external AI tool. See [SECURITY.md](SECURITY.md) for the full threat model.

---

## Contributing

Contributions — especially new secret detection rules with unit tests — are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [x] **v0.1**: 40+ deterministic rules, Redact + Restore tabs, human review table, strict CSP `connect-src 'none'`, custom rules JSON import/export, opt-in high-entropy scanner, separate Emails/Private IPs toggles, keyboard shortcut (`Ctrl+Shift+C`), unit & XSS tests, GitHub Pages CI/CD.
- [ ] **v0.5**: PWA offline installability & downloadable single-file HTML release artifact.
- [ ] **v1.0**: Shared engine CLI (`npx maskpaste` for stdin/stdout) & optional self-hosted team Docker image.

## License

[MIT](LICENSE)
