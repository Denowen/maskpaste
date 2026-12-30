import { describe, expect, it } from 'vitest';
import { SessionVault, detectSecrets, redactText, restoreText } from '../index';

const ALL_CATEGORIES = {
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
};

describe('SessionVault clone & draft-vs-committed isolation', () => {
  it('prevents character-by-character typing from polluting the committed vault', () => {
    const pinnedVault = new SessionVault();
    const partials = ['API_KEY=myse', 'API_KEY=mysec', 'API_KEY=mysecr', 'API_KEY=mysecret1234'];

    let activeVault = pinnedVault.clone();
    for (const draft of partials) {
      activeVault = pinnedVault.clone();
      const matches = detectSecrets(draft, {
        enabledCategories: ALL_CATEGORIES,
        customValues: [],
        customRules: [],
      });
      const res = redactText(draft, matches, new Set(), activeVault);
      // Every partial draft gets _1 instead of accumulating _1, _2, _3, _4
      expect(res.redactedText).toBe('API_KEY=[REDACTED_ENV_SECRET_1]');
      expect(activeVault.size).toBe(1);
      expect(pinnedVault.size).toBe(0);
    }

    // Committing after copy/tab switch stores only the final secret
    const committed = activeVault.clone();
    expect(committed.size).toBe(1);
    expect(committed.getValue('[REDACTED_ENV_SECRET_1]')).toBe('mysecret1234');
  });

  it('preserves committed secrets across separate pastes and clears cleanly', () => {
    let pinnedVault = new SessionVault();

    const first = 'API_KEY=first_secret_111';
    let activeVault = pinnedVault.clone();
    const m1 = detectSecrets(first, { enabledCategories: ALL_CATEGORIES, customValues: [], customRules: [] });
    const r1 = redactText(first, m1, new Set(), activeVault);
    expect(r1.redactedText).toBe('API_KEY=[REDACTED_ENV_SECRET_1]');

    // Commit first paste
    pinnedVault = activeVault.clone();

    // Second paste with a new secret gets _2 while keeping _1 restorable
    const second = 'API_KEY=second_secret_222';
    activeVault = pinnedVault.clone();
    const m2 = detectSecrets(second, { enabledCategories: ALL_CATEGORIES, customValues: [], customRules: [] });
    const r2 = redactText(second, m2, new Set(), activeVault);
    expect(r2.redactedText).toBe('API_KEY=[REDACTED_ENV_SECRET_2]');
    expect(activeVault.size).toBe(2);

    const restored = restoreText('[REDACTED_ENV_SECRET_1] and [REDACTED_ENV_SECRET_2]', activeVault);
    expect(restored.restoredText).toBe('first_secret_111 and second_secret_222');
  });

  it('allows forgetting a secret without affecting other committed entries', () => {
    const pinnedVault = new SessionVault();
    const p1 = pinnedVault.getOrCreatePlaceholder('alpha_1234', 'ENV_SECRET', {
      ruleName: '.env Secret Value',
      category: 'env_secret',
    });
    const p2 = pinnedVault.getOrCreatePlaceholder('beta_5678', 'ENV_SECRET', {
      ruleName: '.env Secret Value',
      category: 'env_secret',
    });

    const cloned = pinnedVault.clone();
    cloned.removePlaceholder(p1);
    // Original vault unaffected until explicitly removed
    expect(pinnedVault.size).toBe(2);
    expect(cloned.size).toBe(1);
    expect(cloned.getValue(p1)).toBeUndefined();
    expect(cloned.getValue(p2)).toBe('beta_5678');
  });
});
