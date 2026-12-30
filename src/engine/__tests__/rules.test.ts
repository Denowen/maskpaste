import { describe, expect, it } from 'vitest';
import { detectSecrets, isPlaceholderLike, type SecretCategory } from '../index';

function allCategories(overrides: Partial<Record<SecretCategory, boolean>> = {}) {
  return {
    private_key: true,
    provider_key: true,
    jwt: true,
    auth_header: true,
    connection_string: true,
    env_secret: true,
    email: true,
    private_ip: true,
    high_entropy: false,
    custom: true,
    ...overrides,
  };
}

function detect(text: string, overrides?: Partial<Record<SecretCategory, boolean>>) {
  return detectSecrets(text, {
    enabledCategories: allCategories(overrides),
    customValues: [],
    customRules: [],
  });
}

// Secrets in tests are assembled dynamically to avoid tripping static GitHub push scanners.
describe('built-in secret detection rules', () => {
  it('detects PEM RSA private key block', () => {
    const pem = [
      ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '),
      'MIIEowIBAAKCAQEA00000000000000000000000000000000000000',
      ['-----END', 'RSA PRIVATE KEY-----'].join(' '),
    ].join('\n');
    const hits = detect(`key:\n${pem}\n`);
    expect(hits.some((m) => m.ruleId === 'pem_private_key' && m.value === pem)).toBe(true);
  });

  it('detects OpenSSH private key block', () => {
    const pem = [
      ['-----BEGIN', 'OPENSSH PRIVATE KEY-----'].join(' '),
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB',
      ['-----END', 'OPENSSH PRIVATE KEY-----'].join(' '),
    ].join('\n');
    const hits = detect(pem);
    expect(hits.some((m) => m.ruleId === 'pem_private_key')).toBe(true);
  });

  it('detects EC private key block', () => {
    const pem = [
      ['-----BEGIN', 'EC PRIVATE KEY-----'].join(' '),
      'MHcCAQEEIFakeMaterialHere00000000000000000000000',
      ['-----END', 'EC PRIVATE KEY-----'].join(' '),
    ].join('\n');
    const hits = detect(pem);
    expect(hits.some((m) => m.ruleId === 'pem_private_key')).toBe(true);
  });

  it('detects OpenAI sk-proj- API key', () => {
    const key = ['sk', 'proj', 'AbCdEf1234567890GhIjKlMnOpQrStUv'].join('-');
    const hits = detect(`export OPENAI_API_KEY=${key}`);
    expect(hits.some((m) => m.ruleId === 'openai_key' && m.value === key)).toBe(true);
  });

  it('detects legacy OpenAI sk- API key', () => {
    const key = ['sk', '1234567890abcdefghijKLMNOPQRST'].join('-');
    const hits = detect(`key is ${key}`);
    expect(hits.some((m) => m.ruleId === 'openai_key' && m.value === key)).toBe(true);
  });

  it('detects Anthropic API key without misclassifying as OpenAI', () => {
    const key = ['sk', 'ant', 'api03', 'AbCdEf1234567890GhIjKlMnOpQr'].join('-');
    const hits = detect(`ANTHROPIC_API_KEY=${key}`);
    expect(hits).toHaveLength(1);
    expect(hits[0].ruleId).toBe('anthropic_key');
    expect(hits[0].value).toBe(key);
  });

  it('detects GitHub classic token (ghp_)', () => {
    const token = ['ghp', 'A'.repeat(36)].join('_');
    const hits = detect(`token=${token}`);
    expect(hits.some((m) => m.ruleId === 'github_token' && m.value === token)).toBe(true);
  });

  it('detects GitHub fine-grained token (github_pat_)', () => {
    const token = ['github_pat', '11AAAA0000BBBB1111CCCC_2222DDDD3333'].join('_');
    const hits = detect(token);
    expect(hits.some((m) => m.ruleId === 'github_token' && m.value === token)).toBe(true);
  });

  it('detects GitLab personal access token (glpat-)', () => {
    const token = ['glpat', 'AbCdEf1234567890GhIj'].join('-');
    const hits = detect(`GITLAB_TOKEN=${token}`);
    expect(hits.some((m) => m.ruleId === 'gitlab_token' && m.value === token)).toBe(true);
  });

  it('detects AWS access key ID (AKIA / ASIA)', () => {
    const akia = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const asia = ['ASIA', '1234567890ABCDEF'].join('');
    const hits = detect(`${akia} and ${asia}`);
    expect(hits.filter((m) => m.ruleId === 'aws_access_key')).toHaveLength(2);
  });

  it('detects AWS secret access key preserving field name', () => {
    const secret = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
    const hits = detect(`AWS_SECRET_ACCESS_KEY=${secret}`);
    expect(hits.some((m) => m.ruleId === 'aws_secret_key' && m.value === secret)).toBe(true);
  });

  it('detects Google API key (AIza)', () => {
    const key = ['AIza', 'Sy' + 'A'.repeat(33)].join('');
    const hits = detect(`GOOGLE_KEY=${key}`);
    expect(hits.some((m) => m.ruleId === 'google_api_key' && m.value === key)).toBe(true);
  });

  it('detects Stripe live, test, and webhook keys', () => {
    const live = ['sk', 'live', '1234567890abcdef123456'].join('_');
    const test = ['rk', 'test', '1234567890abcdef123456'].join('_');
    const wh = ['whsec', '1234567890abcdef1234567890ab'].join('_');
    const hits = detect(`${live}\n${test}\n${wh}`);
    expect(hits.filter((m) => m.ruleId === 'stripe_key')).toHaveLength(3);
  });

  it('detects Slack bot token and webhook URL', () => {
    const tok = ['xoxb', '1234567890', '0987654321', 'AbCdEfGhIjKl'].join('-');
    const hook = ['https://hooks.slack.com/services', 'T00000000', 'B00000000', 'XXXXXXXXXXXX'].join('/');
    const hits = detect(`${tok}\n${hook}`);
    expect(hits.some((m) => m.ruleId === 'slack_token')).toBe(true);
    expect(hits.some((m) => m.ruleId === 'slack_webhook')).toBe(true);
  });

  it('detects Hugging Face token', () => {
    const tok = ['hf', 'AbCdEfGhIjKlMnOpQrStUvWxYz'].join('_');
    const hits = detect(`HF_TOKEN=${tok}`);
    expect(hits.some((m) => m.ruleId === 'huggingface_token')).toBe(true);
  });

  it('detects npm access token', () => {
    const tok = ['npm', 'a'.repeat(36)].join('_');
    const hits = detect(`//registry.npmjs.org/:_authToken=${tok}`);
    expect(hits.some((m) => m.ruleId === 'npm_token')).toBe(true);
  });

  it('detects PyPI API token', () => {
    const tok = ['pypi-AgEIcHlwaS5vcmc', 'AbCdEf1234567890GhIjKl'].join('');
    const hits = detect(tok);
    expect(hits.some((m) => m.ruleId === 'pypi_token')).toBe(true);
  });

  it('detects SendGrid API key', () => {
    const tok = ['SG', 'A'.repeat(22), 'B'.repeat(43)].join('.');
    const hits = detect(`SENDGRID=${tok}`);
    expect(hits.some((m) => m.ruleId === 'sendgrid_key')).toBe(true);
  });

  it('detects Twilio API key', () => {
    const tok = ['SK', '0123456789abcdef0123456789abcdef'].join('');
    const hits = detect(`twilio=${tok}`);
    expect(hits.some((m) => m.ruleId === 'twilio_key')).toBe(true);
  });

  it('detects Discord webhook URL', () => {
    const url = ['https://discord.com/api/webhooks', '123456789012345678', 'AbCdEf123456_xyz'].join('/');
    const hits = detect(url);
    expect(hits.some((m) => m.ruleId === 'discord_webhook')).toBe(true);
  });

  it('detects Supabase personal access token', () => {
    const tok = ['sbp', 'a'.repeat(40)].join('_');
    const hits = detect(tok);
    expect(hits.some((m) => m.ruleId === 'supabase_pat')).toBe(true);
  });

  it('detects Linear API key', () => {
    const tok = ['lin_api', 'A'.repeat(32)].join('_');
    const hits = detect(tok);
    expect(hits.some((m) => m.ruleId === 'linear_key')).toBe(true);
  });

  it('detects DigitalOcean token', () => {
    const tok = ['dop_v1', 'f'.repeat(64)].join('_');
    const hits = detect(tok);
    expect(hits.some((m) => m.ruleId === 'digitalocean_pat')).toBe(true);
  });

  it('detects JWT token', () => {
    const jwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.');
    const hits = detect(`token: ${jwt}`);
    expect(hits.some((m) => m.ruleId === 'jwt_token' && m.value === jwt)).toBe(true);
  });

  it('detects Authorization Bearer header preserving prefix', () => {
    const line = 'Authorization: Bearer opaque_session_token_98765';
    const hits = detect(line);
    expect(hits.some((m) => m.ruleId === 'authorization_header' && m.value === 'opaque_session_token_98765')).toBe(true);
  });

  it('detects Authorization Basic header', () => {
    const line = 'Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==';
    const hits = detect(line);
    expect(hits.some((m) => m.ruleId === 'authorization_header' && m.value === 'dXNlcjpwYXNzd29yZDEyMw==')).toBe(true);
  });

  it('detects X-API-Key header', () => {
    const hits = detect('X-API-Key: my-internal-key-42');
    expect(hits.some((m) => m.ruleId === 'api_key_header' && m.value === 'my-internal-key-42')).toBe(true);
  });

  it('detects Cookie and Set-Cookie headers', () => {
    const hits = detect('Cookie: sid=abc123; csrf=xyz789\nSet-Cookie: sid=newval; HttpOnly');
    expect(hits.filter((m) => m.ruleId === 'cookie_header')).toHaveLength(2);
  });

  it('detects cURL -u / --user credentials quoted and unquoted', () => {
    const hits = detect('curl -u "alice:p@ss1" https://example.com\ncurl --user bob:secret2 https://example.com');
    const credHits = hits.filter((m) => m.ruleId === 'curl_user_flag');
    expect(credHits.map((m) => m.value)).toEqual(['alice:p@ss1', 'bob:secret2']);
  });

  it('detects cURL -b / --cookie values quoted and unquoted', () => {
    const hits = detect("curl -b 'session=abc123' https://example.com\ncurl --cookie sid=def456 https://example.com");
    const cookieHits = hits.filter((m) => m.ruleId === 'curl_cookie_flag');
    expect(cookieHits.map((m) => m.value)).toEqual(['session=abc123', 'sid=def456']);
  });

  it('detects PostgreSQL and MongoDB URL passwords', () => {
    const pg = 'postgres://' + 'admin' + ':' + 'S3cr3t!' + '@db.internal:5432/app';
    const mongo = 'mongodb+srv://' + 'svc' + ':' + 'M0ngoPass' + '@cluster.test/db';
    const hits = detect(`${pg}\n${mongo}`);
    const passHits = hits.filter((m) => m.ruleId === 'url_password');
    expect(passHits.map((m) => m.value)).toEqual(['S3cr3t!', 'M0ngoPass']);
  });

  it('detects Redis URL password without username (:pass@host)', () => {
    const redis = 'redis://' + ':RedisOnlyPass99' + '@cache.local:6379/0';
    const hits = detect(redis);
    expect(hits.some((m) => m.ruleId === 'url_password' && m.value === 'RedisOnlyPass99')).toBe(true);
  });

  it('detects URL query secret parameters', () => {
    const url = 'https://api.example.test/v1/data?page=1&api_key=query_secret_123&token=tok_456';
    const hits = detect(url);
    const qs = hits.filter((m) => m.ruleId === 'url_query_secret');
    expect(qs.map((m) => m.value)).toEqual(['query_secret_123', 'tok_456']);
  });

  it('detects .env secret values (unquoted, quoted, exported)', () => {
    const env = [
      'APP_SECRET=my_super_secret_1',
      'export DB_PASSWORD="quoted_password_2"',
      "SIGNING_KEY='single_quoted_3'",
    ].join('\n');
    const hits = detect(env);
    expect(hits.map((m) => m.value)).toEqual([
      'my_super_secret_1',
      'quoted_password_2',
      'single_quoted_3',
    ]);
  });

  it('skips placeholder-like values in .env / JSON', () => {
    const env = [
      'API_KEY=your_api_key_here',
      'DB_PASSWORD=changeme',
      'JWT_SECRET=${JWT_SECRET}',
      'TOKEN=<INSERT_TOKEN>',
      'AUTH_KEY=xxxxxxxx',
    ].join('\n');
    expect(detect(env)).toHaveLength(0);
    expect(isPlaceholderLike('your_secret_here')).toBe(true);
    expect(isPlaceholderLike('${API_KEY}')).toBe(true);
    expect(isPlaceholderLike('real_secret_value_123')).toBe(false);
  });

  it('detects JSON secret fields', () => {
    const json = JSON.stringify({
      name: 'demo-service',
      client_secret: 'cs_live_value_9988',
      dbPassword: 'DbJsonPassword42',
    });
    const hits = detect(json);
    expect(hits.map((m) => m.value)).toEqual(['cs_live_value_9988', 'DbJsonPassword42']);
  });

  it('detects YAML secret fields', () => {
    const yaml = [
      'service: billing',
      'api_token: "yaml_tok_98765"',
      '  webhook_secret: yaml_wh_43210',
    ].join('\n');
    const hits = detect(yaml);
    expect(hits.map((m) => m.value)).toEqual(['yaml_tok_98765', 'yaml_wh_43210']);
  });

  it('detects email addresses and skips git@ SSH user', () => {
    const hits = detect('Contact ops@acme.test or clone git@github.com:org/repo.git');
    const emails = hits.filter((m) => m.ruleId === 'email_address');
    expect(emails.map((m) => m.value)).toEqual(['ops@acme.test']);
  });

  it('detects RFC1918 private IPv4 addresses only', () => {
    const text = 'internal: 10.0.0.1, 172.16.5.4, 172.31.255.254, 192.168.1.100; public: 8.8.8.8, 172.32.0.1, 11.0.0.1';
    const hits = detect(text);
    const ips = hits.filter((m) => m.ruleId === 'private_ip').map((m) => m.value);
    expect(ips).toEqual(['10.0.0.1', '172.16.5.4', '172.31.255.254', '192.168.1.100']);
  });

  it('ignores normal non-sensitive prose', () => {
    const prose = 'Hello world! This is a normal TypeScript error at line 42: Cannot read properties of undefined.';
    expect(detect(prose)).toHaveLength(0);
  });

  it('handles duplicate identical values on the same line with exact offsets', () => {
    const text = 'API_KEY=dupsecret123; echo dupsecret123';
    const hits = detect(text, { env_secret: true });
    expect(hits[0].start).toBe(8);
    expect(hits[0].end).toBe(20);
    expect(hits[0].value).toBe('dupsecret123');
    expect(hits[0].line).toBe(1);
    expect(hits[0].column).toBe(9);
  });

  it('respects separate email and private_ip category toggles', () => {
    const text = 'email=ops@acme.test ip=10.1.2.3';
    expect(detect(text, { email: false, private_ip: false })).toHaveLength(0);
    expect(detect(text, { email: true, private_ip: false }).map((m) => m.value)).toEqual(['ops@acme.test']);
    expect(detect(text, { email: false, private_ip: true }).map((m) => m.value)).toEqual(['10.1.2.3']);
    expect(detect(text, { email: true, private_ip: true })).toHaveLength(2);
  });

  it('detects JSON Authorization, X-API-Key, and Cookie headers', () => {
    const json = JSON.stringify({
      headers: {
        Authorization: 'Bearer opaque_json_token_9988',
        'X-API-Key': 'opaque_xapi_key_7766',
        Cookie: 'sid=cookie_val_5544',
      },
    });
    const hits = detect(json);
    expect(hits.find((m) => m.ruleId === 'json_authorization_header')?.value).toBe('opaque_json_token_9988');
    expect(hits.find((m) => m.ruleId === 'json_api_key_header')?.value).toBe('opaque_xapi_key_7766');
    expect(hits.find((m) => m.ruleId === 'json_cookie_header')?.value).toBe('sid=cookie_val_5544');
  });

  it('detects hyphenated YAML and JSON secret keys', () => {
    const yaml = [
      'api-key: "yaml_hyph_key_1234"',
      'client-secret: yaml_hyph_secret_5678',
      'auth-token: "yaml_hyph_tok_9012"',
    ].join('\n');
    expect(detect(yaml).map((m) => m.value)).toEqual([
      'yaml_hyph_key_1234',
      'yaml_hyph_secret_5678',
      'yaml_hyph_tok_9012',
    ]);

    const json = JSON.stringify({
      'api-key': 'json_hyph_key_1234',
      'client-secret': 'json_hyph_secret_5678',
      'auth-token': 'json_hyph_tok_9012',
    });
    expect(detect(json).map((m) => m.value)).toEqual([
      'json_hyph_key_1234',
      'json_hyph_secret_5678',
      'json_hyph_tok_9012',
    ]);
  });

  it('skips benign config metadata keys and plain URLs without credentials', () => {
    const config = [
      'token_url: https://auth.example.com/oauth/token',
      'password_min_length: "1234"',
      'secret_key_name: "MY_ENV_VAR"',
      'private_key_path: /etc/ssl/private.pem',
      'api_key_header: "X-Custom-Key"',
      'ACCESS_TOKEN_TTL=3600',
      '{"secret_key_file": "./keys/local.pem", "token_endpoint": "https://api.test/token"}',
    ].join('\n');
    expect(detect(config)).toHaveLength(0);
  });

  it('detects Groq, xAI, Perplexity, Resend, Vercel, and Azure provider keys', () => {
    const groq = ['gsk', 'A'.repeat(24)].join('_');
    const xai = ['xai', 'B'.repeat(24)].join('-');
    const pplx = ['pplx', 'C'.repeat(24)].join('-');
    const resend = ['re', 'D1234567890abcdefghij'].join('_');
    const vercel = ['vcp', 'E'.repeat(24)].join('_');
    const azure = ['AccountKey', 'AbCdEfGhIjKlMnOpQrStUv=='].join('=');

    const hits = detect([groq, xai, pplx, resend, vercel, azure].join('\n'));
    expect(hits.some((m) => m.ruleId === 'groq_key' && m.value === groq)).toBe(true);
    expect(hits.some((m) => m.ruleId === 'xai_key' && m.value === xai)).toBe(true);
    expect(hits.some((m) => m.ruleId === 'perplexity_key' && m.value === pplx)).toBe(true);
    expect(hits.some((m) => m.ruleId === 'resend_key' && m.value === resend)).toBe(true);
    expect(hits.some((m) => m.ruleId === 'vercel_token' && m.value === vercel)).toBe(true);
    expect(hits.some((m) => m.ruleId === 'azure_connection_secret' && m.value === 'AbCdEfGhIjKlMnOpQrStUv==')).toBe(true);
  });
});
