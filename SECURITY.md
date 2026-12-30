# Security Policy

## Threat Model & Guarantees

MaskPaste is designed as a **zero-install, client-side, deterministic redaction helper** before pasting developer snippets into cloud AI tools.

### What MaskPaste guarantees (in production builds)
- **Zero outbound network calls from app code**: enforced by the browser via `<meta http-equiv="Content-Security-Policy" content="... connect-src 'none'; ...">`.
- **Zero persistence**: all raw inputs and placeholder mappings live strictly in JavaScript heap memory (`SessionVault`) and are cleared on page refresh or via **Clear Session**.
- **No `innerHTML` on user input**: highlighted previews are constructed purely with `document.createTextNode` and `textContent`.
- **Single-pass, longest-first restoration**: prevents placeholder prefix collisions and double-replacement.

### What MaskPaste does NOT guarantee
- **100% secret recall**: deterministic regex and Shannon entropy rules can miss proprietary formats, obfuscated/base64-encoded secrets, short passwords, or contextual sensitive data (like customer names or business logic). Always visually review redacted output before pasting.
- **Protection against compromised browser extensions or OS clipboard loggers**: browser CSP cannot block malicious extensions or malware running outside the page sandbox.

## Reporting a Vulnerability

If you discover a security issue (e.g., an XSS path, CSP bypass, ReDoS regex, or accidental data leak), please open a private GitHub Security Advisory on the repository or avoid posting sensitive details in public issues until patched.
