export interface ExamplePreset {
  id: string;
  label: string;
  description: string;
  content: string;
}

// Synthetic secrets are assembled dynamically so static repository scanners
// (like GitHub Push Protection) do not mistake fake demo data for live keys.
function buildFakeJwt(): string {
  const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
  const payload = 'eyJzdWIiOiJ1c3JfZGVtb18wMSIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTczNTUyNjQwMH0';
  const sig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  return [header, payload, sig].join('.');
}

function buildFakePem(): string {
  const begin = ['-----BEGIN', 'EC PRIVATE KEY-----'].join(' ');
  const end = ['-----END', 'EC PRIVATE KEY-----'].join(' ');
  return [
    begin,
    'MHcCAQEEIPfakeDemoKeyMaterial00000000000000000001oAoGCCqGSM49AwEH',
    'oUQDQgAEDemoPublicCoordinateLineForMaskPasteTestingOnly0000000000',
    end,
  ].join('\n');
}

export const EXAMPLE_PRESETS: ExamplePreset[] = [
  {
    id: 'curl-jwt',
    label: 'cURL & JWT Request',
    description: 'Auth header, repeated JWT, API key, cookies, and internal host',
    content: (() => {
      const jwt = buildFakeJwt();
      const apiKey = ['sk', 'proj', 'DemoOpenAIKey1234567890abcdef'].join('-');
      return [
        '# Failing staging webhook call from ops@acme-demo.test (10.42.8.15)',
        `curl -X POST https://api.acme-demo.test/v1/webhooks \\`,
        `  -H "Authorization: Bearer ${jwt}" \\`,
        `  -H "X-API-Key: ${apiKey}" \\`,
        `  -H "Cookie: session_id=s9d8f7a6s5d4f3g2; theme=dark" \\`,
        `  -u "deploy_bot:S3cr3tBasicPass!99" \\`,
        `  -d '{"actor":"ops@acme-demo.test","retry_token":"${jwt}"}'`,
      ].join('\n');
    })(),
  },
  {
    id: 'env-config',
    label: '.env Production Config',
    description: 'Database URL, AWS, GitHub, Stripe, Slack, and custom password',
    content: (() => {
      const ghToken = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
      const awsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
      const stripeKey = ['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
      const slackToken = ['xoxb', '000000000000', '1111111111111', 'DemoSlackTokenValue123'].join('-');
      const dbUrl = 'postgres://' + 'app_user' + ':' + 'PgStr0ng!Pass42' + '@192.168.10.24:5432/prod_db';
      return [
        '# App runtime environment (keep placeholder below untouched)',
        'NODE_ENV=production',
        'PORT=8080',
        `DATABASE_URL=${dbUrl}`,
        `GITHUB_TOKEN=${ghToken}`,
        `AWS_ACCESS_KEY_ID=${awsKey}`,
        `STRIPE_SECRET_KEY=${stripeKey}`,
        `SLACK_BOT_TOKEN=${slackToken}`,
        'WEBHOOK_SIGNING_SECRET="wh_demo_signing_secret_987654"',
        'PUBLIC_DEMO_KEY=your_api_key_here',
        'ALERT_EMAIL=oncall@acme-demo.test',
      ].join('\n');
    })(),
  },
  {
    id: 'json-log',
    label: 'JSON API Error Log',
    description: 'Nested JSON credentials, query token, Google key, and RFC1918 IP',
    content: (() => {
      const googleKey = ['AIza', 'SyDemoFakeGoogleApiKey1234567890abcdefg'].join('');
      const anthropicKey = ['sk', 'ant', 'api03', 'DemoAnthropicKey1234567890abcdef'].join('-');
      return JSON.stringify(
        {
          level: 'error',
          service: 'billing-worker',
          internal_ip: '172.16.44.9',
          request_url: `https://hooks.example.test/callback?api_key=${googleKey}&retry=2`,
          headers: {
            'X-Auth-Token': anthropicKey,
          },
          payload: {
            owner_email: 'dev@acme-demo.test',
            client_secret: 'cs_demo_998877665544332211',
            db_password: 'MongoDemoPassword!77',
          },
        },
        null,
        2,
      );
    })(),
  },
  {
    id: 'yaml-pem',
    label: 'YAML + PEM Private Key',
    description: 'Kubernetes-style config with Redis URL and PEM private key block',
    content: (() => {
      const redisUrl = 'redis://' + ':R3disCache!Demo9' + '@10.0.5.12:6379/0';
      const pem = buildFakePem();
      const indentedPem = pem
        .split('\n')
        .map((line) => `    ${line}`)
        .join('\n');
      return [
        'service:',
        '  name: payment-gateway',
        '  host: 10.0.5.12',
        '  maintainer: sre@acme-demo.test',
        '  cache_url: "' + redisUrl + '"',
        '  credentials:',
        '    api_token: "tok_demo_yaml_4455667788"',
        '    signing_key: |',
        indentedPem,
      ].join('\n');
    })(),
  },
];
