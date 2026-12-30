import { describe, expect, it } from 'vitest';
import {
  EXAMPLE_PRESETS,
  SessionVault,
  detectSecrets,
  redactText,
  restoreText,
  type SecretCategory,
} from '../index';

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

describe('overlap resolution, redaction, and restoration', () => {
  it('prefers JWT rule over Authorization header when a JWT is inside Bearer', () => {
    const jwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.');
    const text = `Authorization: Bearer ${jwt}`;
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].ruleId).toBe('jwt_token');
    expect(matches[0].value).toBe(jwt);
  });

  it('prefers AWS Access Key rule over .env secret rule', () => {
    const akia = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const text = `AWS_ACCESS_KEY_ID=${akia}`;
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].ruleId).toBe('aws_access_key');
  });

  it('maps identical secrets to the exact same placeholder across lines and pastes', () => {
    const vault = new SessionVault();
    const secret = 'tok_repeated_secret_999';
    const text1 = `API_TOKEN=${secret}\nAUTH_TOKEN=${secret}`;
    const m1 = detectSecrets(text1, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    const r1 = redactText(text1, m1, new Set(), vault);
    expect(r1.uniqueSecretCount).toBe(1);
    expect(r1.maskedOccurrenceCount).toBe(2);
    expect(r1.redactedText).toBe('API_TOKEN=[REDACTED_ENV_SECRET_1]\nAUTH_TOKEN=[REDACTED_ENV_SECRET_1]');

    const text2 = `{"api_token": "${secret}"}`;
    const m2 = detectSecrets(text2, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    const r2 = redactText(text2, m2, new Set(), vault);
    expect(r2.redactedText).toBe('{"api_token": "[REDACTED_ENV_SECRET_1]"}');
  });

  it('supports excluding false-positive matches individually', () => {
    const vault = new SessionVault();
    const text = 'owner=ops@acme.test backup=public@acme.test';
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    expect(matches).toHaveLength(2);
    const excluded = new Set([matches[1].id]);
    const res = redactText(text, matches, excluded, vault);
    expect(res.redactedText).toBe('owner=[REDACTED_EMAIL_1] backup=public@acme.test');
    expect(res.maskedOccurrenceCount).toBe(1);
  });

  it('supports literal custom secret values', () => {
    const vault = new SessionVault();
    const text = 'Deploying project-apollo-internal for tenant ACME-9942';
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: ['ACME-9942'],
      customRules: [],
    });
    const res = redactText(text, matches, new Set(), vault);
    expect(res.redactedText).toBe('Deploying project-apollo-internal for tenant [REDACTED_CUSTOM_1]');
    expect(restoreText(res.redactedText, vault).restoredText).toBe(text);
  });

  it('supports custom regex rules and ignores invalid regex gracefully', () => {
    const vault = new SessionVault();
    const text = 'ticket=CUST-12345678 ok';
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [
        {
          id: 'bad',
          name: 'Broken',
          pattern: '[unclosed(',
          placeholderPrefix: 'BAD',
          enabled: true,
        },
        {
          id: 'cust',
          name: 'Customer ID',
          pattern: 'CUST-\\d{8}',
          placeholderPrefix: 'CUST_ID',
          enabled: true,
        },
        {
          id: 'off',
          name: 'Disabled',
          pattern: 'ticket',
          placeholderPrefix: 'TICKET',
          enabled: false,
        },
      ],
    });
    expect(matches).toHaveLength(1);
    const res = redactText(text, matches, new Set(), vault);
    expect(res.redactedText).toBe('ticket=[REDACTED_CUST_ID_1] ok');
  });

  it('restores placeholders longest-first without prefix collision', () => {
    const vault = new SessionVault();
    const vals = Array.from({ length: 12 }, (_, i) => `secret_val_${i + 1}`);
    const placeholders = vals.map((v) =>
      vault.getOrCreatePlaceholder(v, 'JWT', { ruleName: 'JWT', category: 'jwt' }),
    );
    expect(placeholders[0]).toBe('[REDACTED_JWT_1]');
    expect(placeholders[9]).toBe('[REDACTED_JWT_10]');
    expect(placeholders[10]).toBe('[REDACTED_JWT_11]');

    const input = `${placeholders[10]} ${placeholders[9]} ${placeholders[0]}`;
    const restored = restoreText(input, vault);
    expect(restored.restoredText).toBe('secret_val_11 secret_val_10 secret_val_1');
    expect(restored.restoredCount).toBe(3);
    expect(restored.unknownPlaceholders).toHaveLength(0);
  });

  it('performs single-pass restore so secret values containing placeholder text are not double-replaced', () => {
    const vault = new SessionVault();
    const p1 = vault.getOrCreatePlaceholder('VALUE_ONE', 'TOKEN', {
      ruleName: 'Token',
      category: 'custom',
    });
    const p2 = vault.getOrCreatePlaceholder(`contains ${p1}`, 'TOKEN', {
      ruleName: 'Token',
      category: 'custom',
    });
    const restored = restoreText(`out=${p2}`, vault);
    expect(restored.restoredText).toBe(`out=contains ${p1}`);
    expect(restored.restoredCount).toBe(1);
  });

  it('reports unknown placeholders without crashing', () => {
    const vault = new SessionVault();
    const p1 = vault.getOrCreatePlaceholder('real_secret', 'API_KEY', {
      ruleName: 'API Key',
      category: 'provider_key',
    });
    const restored = restoreText(`a=${p1} b=[REDACTED_UNKNOWN_99] c=[REDACTED_UNKNOWN_99]`, vault);
    expect(restored.restoredText).toBe('a=real_secret b=[REDACTED_UNKNOWN_99] c=[REDACTED_UNKNOWN_99]');
    expect(restored.restoredCount).toBe(1);
    expect(restored.unknownPlaceholders).toEqual(['[REDACTED_UNKNOWN_99]']);
  });

  it('wipes all mappings on vault.clear() and supports removePlaceholder()', () => {
    const vault = new SessionVault();
    const p1 = vault.getOrCreatePlaceholder('s1', 'KEY', { ruleName: 'Key', category: 'custom' });
    const p2 = vault.getOrCreatePlaceholder('s2', 'KEY', { ruleName: 'Key', category: 'custom' });
    expect(vault.size).toBe(2);
    expect(vault.removePlaceholder(p1)).toBe(true);
    expect(vault.getValue(p1)).toBeUndefined();
    expect(vault.getValue(p2)).toBe('s2');
    vault.clear();
    expect(vault.size).toBe(0);
    expect(vault.entries()).toHaveLength(0);
  });

  it('computes accurate multi-line line and column numbers', () => {
    const text = 'line one\nline two\n  ip=192.168.1.5';
    const matches = detectSecrets(text, {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].line).toBe(3);
    expect(matches[0].column).toBe(6);
  });

  it('handles empty inputs gracefully', () => {
    const vault = new SessionVault();
    const matches = detectSecrets('', {
      enabledCategories: allCategories(),
      customValues: [],
      customRules: [],
    });
    expect(matches).toHaveLength(0);
    const red = redactText('', matches, new Set(), vault);
    expect(red.redactedText).toBe('');
    const res = restoreText('', vault);
    expect(res.restoredText).toBe('');
    expect(res.restoredCount).toBe(0);
  });

  it('round-trips every example preset with 100% fidelity', () => {
    for (const preset of EXAMPLE_PRESETS) {
      const vault = new SessionVault();
      const matches = detectSecrets(preset.content, {
        enabledCategories: allCategories(),
        customValues: [],
        customRules: [],
      });
      expect(matches.length, `preset ${preset.id} should detect secrets`).toBeGreaterThan(2);

      const redacted = redactText(preset.content, matches, new Set(), vault);
      expect(redacted.redactedText).not.toBe(preset.content);

      const restored = restoreText(redacted.redactedText, vault);
      expect(restored.unknownPlaceholders).toHaveLength(0);
      expect(restored.restoredText).toBe(preset.content);
    }
  });
});
