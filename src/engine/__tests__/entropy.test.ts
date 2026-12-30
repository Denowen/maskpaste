import { describe, expect, it } from 'vitest';
import { scanHighEntropyTokens, shannonEntropy } from '../entropy';

describe('entropy scanner', () => {
  it('computes Shannon entropy accurately', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('ab')).toBeCloseTo(1, 5);
    expect(shannonEntropy('abcd')).toBeCloseTo(2, 5);
  });

  it('detects random high-entropy opaque tokens', () => {
    const token = 'Kz9mP4xQ7wR2vT8nB5jL3hF6yD1sA0cE';
    const hits = scanHighEntropyTokens(`custom_tok="${token}"`, 20, 4.3);
    expect(hits).toHaveLength(1);
    expect(hits[0].value).toBe(token);
    expect(hits[0].category).toBe('high_entropy');
    expect(hits[0].entropy).toBeGreaterThan(4.3);
  });

  it('skips UUIDs', () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    expect(scanHighEntropyTokens(`request_id=${uuid}`)).toHaveLength(0);
  });

  it('skips 40-char lowercase hex git commit SHAs', () => {
    const sha = 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3';
    expect(scanHighEntropyTokens(`commit=${sha}`)).toHaveLength(0);
  });

  it('skips already-redacted placeholder tokens', () => {
    expect(scanHighEntropyTokens('[REDACTED_HIGH_ENTROPY_1]')).toHaveLength(0);
    expect(scanHighEntropyTokens('[REDACTED_OPENAI_KEY_12]')).toHaveLength(0);
  });

  it('skips kebab-case and snake_case identifiers', () => {
    expect(
      scanHighEntropyTokens('my-super-long-component-header-wrapper-class'),
    ).toHaveLength(0);
    expect(
      scanHighEntropyTokens('VERY_LONG_CONFIGURATION_FLAG_NAME_HERE'),
    ).toHaveLength(0);
  });

  it('skips source file paths', () => {
    expect(
      scanHighEntropyTokens('src/components/settings/SecurityBanner/index.tsx'),
    ).toHaveLength(0);
  });

  it('skips short tokens below minLength', () => {
    expect(scanHighEntropyTokens('Ab3$dE9fG2hJ', 20, 4.3)).toHaveLength(0);
  });
});
