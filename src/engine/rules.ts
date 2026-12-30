import type { CategoryMeta, RuleDefinition } from './types';

export const CATEGORY_LIST: CategoryMeta[] = [
  {
    id: 'private_key',
    label: 'Private Keys',
    description: 'PEM / OpenSSH / PGP private key blocks',
    defaultEnabled: true,
  },
  {
    id: 'provider_key',
    label: 'API Keys',
    description: 'OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack & more',
    defaultEnabled: true,
  },
  {
    id: 'jwt',
    label: 'JWTs',
    description: 'JSON Web Tokens (eyJ...)',
    defaultEnabled: true,
  },
  {
    id: 'auth_header',
    label: 'Auth & cURL',
    description: 'Authorization, Cookie, X-API-Key headers & cURL -u/-b flags',
    defaultEnabled: true,
  },
  {
    id: 'connection_string',
    label: 'DB & URLs',
    description: 'Connection string passwords & secret query parameters',
    defaultEnabled: true,
  },
  {
    id: 'env_secret',
    label: '.env / JSON / YAML',
    description: 'Key-value secrets matching SECRET, TOKEN, KEY, PASSWORD, etc.',
    defaultEnabled: true,
  },
  {
    id: 'email',
    label: 'Emails',
    description: 'Email addresses (skips git@)',
    defaultEnabled: true,
  },
  {
    id: 'private_ip',
    label: 'Private IPs',
    description: 'RFC1918 internal IPv4 addresses (10.x, 172.16–31.x, 192.168.x)',
    defaultEnabled: true,
  },
  {
    id: 'high_entropy',
    label: 'High Entropy',
    description: 'Flag unknown high-entropy tokens (Shannon entropy >= 4.3)',
    defaultEnabled: false,
  },
];

const PLACEHOLDER_EXACT = new Set([
  'true',
  'false',
  'null',
  'none',
  'nil',
  'undefined',
  'empty',
  'changeme',
  'change_me',
  'change-me',
  'secret',
  'password',
  'token',
  'api_key',
  'apikey',
  'example',
  'placeholder',
  'your_key',
  'your-key',
  'your_token',
  'your-token',
  'your_secret',
  'your-secret',
  'your_password',
  'your-password',
  'your_api_key',
  'your-api-key',
  'your_key_here',
  'your_token_here',
  'your_secret_here',
  'your_password_here',
  'your_api_key_here',
  'todo',
  'fixme',
  'tbd',
  'redacted',
  'masked',
  'hidden',
]);

export function isPlaceholderLike(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;

  // Already redacted by MaskPaste
  if (/^\[REDACTED_[A-Z0-9_]+_\d+\]$/.test(trimmed)) return true;

  // Template / env interpolation expressions
  if (/^\$\{[^}]+\}$/.test(trimmed)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(trimmed)) return true;
  if (/^<[^>]+>$/.test(trimmed)) return true;
  if (/^\{\{[^}]+\}\}$/.test(trimmed)) return true;
  if (/^process\.env\.[A-Za-z0-9_]+$/.test(trimmed)) return true;
  if (/^os\.environ/i.test(trimmed)) return true;

  // Repeated masking characters like **** or xxxx or ----
  if (/^[*xX._-]{3,}$/.test(trimmed)) return true;

  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_EXACT.has(lower)) return true;
  if (
    /^(?:your|replace|insert|enter)[_-](?:[a-z0-9]+[_-])*(?:key|token|secret|pass|password|id)(?:[_-]here)?$/i.test(
      lower,
    )
  ) {
    return true;
  }
  if (/^my[_-](?:api[_-]?)?(?:key|token|secret|pass|password)(?:[_-]here)?$/i.test(lower)) {
    return true;
  }
  if (/^example[_-]/i.test(lower)) return true;

  return false;
}

const SENSITIVE_KEY_PART =
  '(?:secret|token|api[-_]?key|access[-_]?key|private[-_]?key|password|passwd|pwd|auth[-_]?key|auth[-_]?token|client[-_]?secret|signing[-_]?key|encryption[-_]?key|webhook[-_]?secret|db[-_]?pass|credential)';

const BENIGN_KEY_SUFFIX_REGEX =
  /[-_](?:url|uri|endpoint|path|file|dir|folder|name|type|header|length|min[-_]?length|max[-_]?length|ttl|timeout|expiry|expires|enabled|disabled|required|optional|format|algorithm|alg|issuer|audience|scope|scopes|prefix|suffix|version|count|limit|mode|env|var|field|label|title|description|hint|placeholder|example)$/i;

function isBenignConfigMatch(fullMatch: string, value: string): boolean {
  const trimmedVal = value.trim();
  // Plain URLs without credentials are handled separately by url_password / url_query_secret
  if (/^https?:\/\//i.test(trimmedVal)) return true;
  // Filesystem paths such as /etc/ssl/private.pem or ./certs/key.pem
  if (/^(?:\.?\/)/.test(trimmedVal)) return true;

  // Extract the key name before '=' or ':'
  const sepIdx = fullMatch.search(/[=:]/);
  if (sepIdx > 0) {
    const rawKey = fullMatch
      .slice(0, sepIdx)
      .trim()
      .replace(/^export\s+/i, '')
      .replace(/^-\s*/, '')
      .replace(/^['"]|['"]$/g, '');
    if (BENIGN_KEY_SUFFIX_REGEX.test(rawKey)) return true;
  }

  return false;
}

export const BUILT_IN_RULES: RuleDefinition[] = [
  // ── Priority 100: Private Keys ───────────────────────────────────────────
  {
    id: 'pem_private_key',
    name: 'PEM Private Key',
    category: 'private_key',
    placeholderPrefix: 'PEM_KEY',
    priority: 100,
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/,
    confidence: 'high',
  },

  // ── Priority 90: Provider API Keys & Tokens ──────────────────────────────
  {
    id: 'anthropic_key',
    name: 'Anthropic API Key',
    category: 'provider_key',
    placeholderPrefix: 'ANTHROPIC_KEY',
    priority: 92,
    pattern: /\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'openai_key',
    name: 'OpenAI API Key',
    category: 'provider_key',
    placeholderPrefix: 'OPENAI_KEY',
    priority: 90,
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/,
    confidence: 'high',
    filter: (val) => !val.startsWith('sk-ant-'),
  },
  {
    id: 'github_token',
    name: 'GitHub Token',
    category: 'provider_key',
    placeholderPrefix: 'GITHUB_TOKEN',
    priority: 90,
    pattern:
      /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/,
    confidence: 'high',
  },
  {
    id: 'gitlab_token',
    name: 'GitLab Token',
    category: 'provider_key',
    placeholderPrefix: 'GITLAB_TOKEN',
    priority: 90,
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'aws_access_key',
    name: 'AWS Access Key ID',
    category: 'provider_key',
    placeholderPrefix: 'AWS_KEY',
    priority: 90,
    pattern: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/,
    confidence: 'high',
  },
  {
    id: 'aws_secret_key',
    name: 'AWS Secret Access Key',
    category: 'provider_key',
    placeholderPrefix: 'AWS_SECRET',
    priority: 90,
    pattern:
      /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/,
    captureGroup: 1,
    confidence: 'high',
  },
  {
    id: 'google_api_key',
    name: 'Google API Key',
    category: 'provider_key',
    placeholderPrefix: 'GOOGLE_KEY',
    priority: 90,
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
    confidence: 'high',
  },
  {
    id: 'stripe_key',
    name: 'Stripe API / Webhook Key',
    category: 'provider_key',
    placeholderPrefix: 'STRIPE_KEY',
    priority: 90,
    pattern:
      /\b(?:(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}|whsec_[0-9a-zA-Z]{24,})\b/,
    confidence: 'high',
  },
  {
    id: 'slack_token',
    name: 'Slack Token',
    category: 'provider_key',
    placeholderPrefix: 'SLACK_TOKEN',
    priority: 90,
    pattern: /\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{10,}\b/,
    confidence: 'high',
  },
  {
    id: 'slack_webhook',
    name: 'Slack Webhook URL',
    category: 'provider_key',
    placeholderPrefix: 'SLACK_WEBHOOK',
    priority: 90,
    pattern:
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/,
    confidence: 'high',
  },
  {
    id: 'huggingface_token',
    name: 'Hugging Face Token',
    category: 'provider_key',
    placeholderPrefix: 'HF_TOKEN',
    priority: 90,
    pattern: /\bhf_[A-Za-z0-9]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'npm_token',
    name: 'npm Access Token',
    category: 'provider_key',
    placeholderPrefix: 'NPM_TOKEN',
    priority: 90,
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/,
    confidence: 'high',
  },
  {
    id: 'pypi_token',
    name: 'PyPI API Token',
    category: 'provider_key',
    placeholderPrefix: 'PYPI_TOKEN',
    priority: 90,
    pattern: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'sendgrid_key',
    name: 'SendGrid API Key',
    category: 'provider_key',
    placeholderPrefix: 'SENDGRID_KEY',
    priority: 90,
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/,
    confidence: 'high',
  },
  {
    id: 'twilio_key',
    name: 'Twilio API Key',
    category: 'provider_key',
    placeholderPrefix: 'TWILIO_KEY',
    priority: 90,
    pattern: /\bSK[0-9a-fA-F]{32}\b/,
    confidence: 'high',
  },
  {
    id: 'discord_webhook',
    name: 'Discord Webhook URL',
    category: 'provider_key',
    placeholderPrefix: 'WEBHOOK_URL',
    priority: 90,
    pattern:
      /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/,
    confidence: 'high',
  },
  {
    id: 'supabase_pat',
    name: 'Supabase Access Token',
    category: 'provider_key',
    placeholderPrefix: 'SUPABASE_TOKEN',
    priority: 90,
    pattern: /\bsbp_[a-f0-9]{40}\b/,
    confidence: 'high',
  },
  {
    id: 'linear_key',
    name: 'Linear API Key',
    category: 'provider_key',
    placeholderPrefix: 'LINEAR_KEY',
    priority: 90,
    pattern: /\blin_api_[A-Za-z0-9]{30,}\b/,
    confidence: 'high',
  },
  {
    id: 'digitalocean_pat',
    name: 'DigitalOcean Token',
    category: 'provider_key',
    placeholderPrefix: 'DO_TOKEN',
    priority: 90,
    pattern: /\bdop_v1_[a-f0-9]{64}\b/,
    confidence: 'high',
  },
  {
    id: 'groq_key',
    name: 'Groq API Key',
    category: 'provider_key',
    placeholderPrefix: 'GROQ_KEY',
    priority: 90,
    pattern: /\bgsk_[A-Za-z0-9]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'xai_key',
    name: 'xAI API Key',
    category: 'provider_key',
    placeholderPrefix: 'XAI_KEY',
    priority: 90,
    pattern: /\bxai-[A-Za-z0-9]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'perplexity_key',
    name: 'Perplexity API Key',
    category: 'provider_key',
    placeholderPrefix: 'PPLX_KEY',
    priority: 90,
    pattern: /\bpplx-[A-Za-z0-9]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'resend_key',
    name: 'Resend API Key',
    category: 'provider_key',
    placeholderPrefix: 'RESEND_KEY',
    priority: 90,
    pattern: /\bre_[A-Za-z0-9_]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'vercel_token',
    name: 'Vercel Token',
    category: 'provider_key',
    placeholderPrefix: 'VERCEL_TOKEN',
    priority: 90,
    pattern: /\bvcp_[A-Za-z0-9]{20,}\b/,
    confidence: 'high',
  },
  {
    id: 'azure_connection_secret',
    name: 'Azure Connection Secret',
    category: 'provider_key',
    placeholderPrefix: 'AZURE_KEY',
    priority: 90,
    pattern:
      /(?:AccountKey|SharedAccessKey|SharedAccessSignature)=([A-Za-z0-9+/=_%-]{16,})/,
    captureGroup: 1,
    confidence: 'high',
  },

  // ── Priority 85: JWT ─────────────────────────────────────────────────────
  {
    id: 'jwt_token',
    name: 'JSON Web Token (JWT)',
    category: 'jwt',
    placeholderPrefix: 'JWT',
    priority: 85,
    pattern:
      /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    confidence: 'high',
  },

  // ── Priority 75: Connection Strings & URL Query Secrets ──────────────────
  {
    id: 'url_password',
    name: 'URL / DB Password',
    category: 'connection_string',
    placeholderPrefix: 'DB_PASS',
    priority: 75,
    pattern:
      /(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|sftp|smtp|smtps):\/\/[^:@/\s'"]*:([^@/\s'"]+)@/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'url_query_secret',
    name: 'URL Query Secret',
    category: 'connection_string',
    placeholderPrefix: 'QUERY_SECRET',
    priority: 75,
    pattern:
      /[?&](?:api_key|apikey|token|access_token|refresh_token|secret|password|passwd|auth|key|sig|signature)=([^&\s'"#]{4,})/i,
    captureGroup: 1,
    confidence: 'medium',
    filter: (val) => !isPlaceholderLike(val),
  },

  // ── Priority 70-72: HTTP Auth Headers (Plain & JSON) & cURL Flags ────────
  {
    id: 'json_authorization_header',
    name: 'JSON Authorization Header',
    category: 'auth_header',
    placeholderPrefix: 'AUTH_TOKEN',
    priority: 71,
    pattern:
      /"(?:Authorization|Proxy-Authorization)"\s*:\s*"(?:Bearer|Basic|Token|ApiKey|Digest)?\s*([^"\r\n]{6,})"/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'json_api_key_header',
    name: 'JSON API Key Header',
    category: 'auth_header',
    placeholderPrefix: 'API_KEY',
    priority: 71,
    pattern:
      /"(?:X-API-Key|X-Auth-Token|X-Access-Token|X-Secret-Key|Api-Key|X-Amz-Security-Token|X-Goog-Api-Key)"\s*:\s*"([^"\r\n]{4,})"/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'json_cookie_header',
    name: 'JSON Cookie Header',
    category: 'auth_header',
    placeholderPrefix: 'COOKIE',
    priority: 71,
    pattern: /"(?:Set-Cookie|Cookie)"\s*:\s*"([^"\r\n]{4,})"/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'authorization_header',
    name: 'Authorization Header',
    category: 'auth_header',
    placeholderPrefix: 'AUTH_TOKEN',
    priority: 70,
    pattern:
      /\bAuthorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Digest)?\s*([^\r\n'"\\]{6,})/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'api_key_header',
    name: 'API Key Header',
    category: 'auth_header',
    placeholderPrefix: 'API_KEY',
    priority: 70,
    pattern:
      /\b(?:X-API-Key|X-Auth-Token|X-Access-Token|X-Secret-Key|Api-Key|X-Amz-Security-Token|X-Goog-Api-Key)\s*:\s*([^\r\n'"\\]{4,})/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'cookie_header',
    name: 'Cookie Header',
    category: 'auth_header',
    placeholderPrefix: 'COOKIE',
    priority: 70,
    pattern: /\b(?:Set-Cookie|Cookie)\s*:\s*([^\r\n'"\\]{4,})/i,
    captureGroup: 1,
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'curl_user_flag',
    name: 'cURL Basic Auth (-u)',
    category: 'auth_header',
    placeholderPrefix: 'CURL_CRED',
    priority: 72,
    pattern:
      /(?:^|\s)(?:-u|--user)(?:\s+|=)(?:'([^'\r\n]+)'|"([^"\r\n]+)"|([^\s\\]+))/,
    captureGroups: [1, 2, 3],
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },
  {
    id: 'curl_cookie_flag',
    name: 'cURL Cookie Flag (-b)',
    category: 'auth_header',
    placeholderPrefix: 'COOKIE',
    priority: 72,
    pattern:
      /(?:^|\s)(?:-b|--cookie)(?:\s+|=)(?:'([^'\r\n]+)'|"([^"\r\n]+)"|([^\s\\]+))/,
    captureGroups: [1, 2, 3],
    confidence: 'high',
    filter: (val) => !isPlaceholderLike(val),
  },

  // ── Priority 55: Structured .env / JSON / YAML Secrets ───────────────────
  {
    id: 'json_secret',
    name: 'JSON Secret Field',
    category: 'env_secret',
    placeholderPrefix: 'JSON_SECRET',
    priority: 55,
    pattern: new RegExp(
      `"[A-Za-z0-9_.-]*${SENSITIVE_KEY_PART}[A-Za-z0-9_.-]*"\\s*:\\s*"([^"\\r\\n]{4,})"`,
      'i',
    ),
    captureGroup: 1,
    confidence: 'medium',
    filter: (val, fullMatch) =>
      !isPlaceholderLike(val) && !isBenignConfigMatch(fullMatch, val),
  },
  {
    id: 'env_secret',
    name: '.env Secret Value',
    category: 'env_secret',
    placeholderPrefix: 'ENV_SECRET',
    priority: 55,
    pattern: new RegExp(
      `^[ \\t]*(?:export[ \\t]+)?[A-Z0-9_]*${SENSITIVE_KEY_PART}[A-Z0-9_]*[ \\t]*=[ \\t]*(?:'([^'\\r\\n]+)'|"([^"\\r\\n]+)"|([^\\s;#\\r\\n]+))`,
      'im',
    ),
    captureGroups: [1, 2, 3],
    confidence: 'medium',
    filter: (val, fullMatch) =>
      val.trim().length >= 4 &&
      !isPlaceholderLike(val) &&
      !isBenignConfigMatch(fullMatch, val),
  },
  {
    id: 'yaml_secret',
    name: 'YAML Secret Value',
    category: 'env_secret',
    placeholderPrefix: 'YAML_SECRET',
    priority: 54,
    pattern: new RegExp(
      `^[ \\t]*-?[ \\t]*[A-Za-z0-9_.-]*${SENSITIVE_KEY_PART}[A-Za-z0-9_.-]*[ \\t]*:[ \\t]+(?:'([^'\\r\\n]+)'|"([^"\\r\\n]+)"|([^\\s#,\\[\\]{}\\r\\n]+))`,
      'im',
    ),
    captureGroups: [1, 2, 3],
    confidence: 'medium',
    filter: (val, fullMatch) =>
      val.trim().length >= 4 &&
      !isPlaceholderLike(val) &&
      !isBenignConfigMatch(fullMatch, val),
  },

  // ── Priority 40: PII & Internal Network ──────────────────────────────────
  {
    id: 'email_address',
    name: 'Email Address',
    category: 'email',
    placeholderPrefix: 'EMAIL',
    priority: 40,
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
    confidence: 'medium',
    filter: (_val, fullMatch) => {
      // Avoid matching git@github.com SSH URLs where user is generic "git"
      return !fullMatch.toLowerCase().startsWith('git@');
    },
  },
  {
    id: 'private_ip',
    name: 'Private IPv4 (RFC1918)',
    category: 'private_ip',
    placeholderPrefix: 'INTERNAL_IP',
    priority: 40,
    pattern:
      /\b(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/,
    confidence: 'medium',
  },
];
