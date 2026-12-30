import type { SecretCategory, VaultEntry } from './types';

function sanitizePrefix(prefix: string): string {
  const cleaned = prefix
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'SECRET';
}

/**
 * Strictly in-memory bidirectional mapping between raw secrets and deterministic
 * placeholders for the current browser session. Never persisted to disk or web storage.
 */
export class SessionVault {
  private readonly valueToPlaceholder = new Map<string, string>();
  private readonly placeholderToEntry = new Map<string, VaultEntry>();
  private readonly prefixCounters = new Map<string, number>();

  get size(): number {
    return this.placeholderToEntry.size;
  }

  getOrCreatePlaceholder(
    value: string,
    prefix: string,
    meta: { ruleName: string; category: SecretCategory },
  ): string {
    const existing = this.valueToPlaceholder.get(value);
    if (existing) return existing;

    const safePrefix = sanitizePrefix(prefix);
    let nextNum = (this.prefixCounters.get(safePrefix) ?? 0) + 1;
    let candidate = `[REDACTED_${safePrefix}_${nextNum}]`;

    // Guard against any theoretical collision after partial deletions
    while (this.placeholderToEntry.has(candidate)) {
      nextNum++;
      candidate = `[REDACTED_${safePrefix}_${nextNum}]`;
    }

    this.prefixCounters.set(safePrefix, nextNum);
    this.valueToPlaceholder.set(value, candidate);
    this.placeholderToEntry.set(candidate, {
      placeholder: candidate,
      value,
      ruleName: meta.ruleName,
      category: meta.category,
    });

    return candidate;
  }

  getValue(placeholder: string): string | undefined {
    return this.placeholderToEntry.get(placeholder)?.value;
  }

  getPlaceholder(value: string): string | undefined {
    return this.valueToPlaceholder.get(value);
  }

  removePlaceholder(placeholder: string): boolean {
    const entry = this.placeholderToEntry.get(placeholder);
    if (!entry) return false;
    this.placeholderToEntry.delete(placeholder);
    this.valueToPlaceholder.delete(entry.value);
    return true;
  }

  entries(): VaultEntry[] {
    return Array.from(this.placeholderToEntry.values());
  }

  clear(): void {
    this.valueToPlaceholder.clear();
    this.placeholderToEntry.clear();
    this.prefixCounters.clear();
  }

  /**
   * Deep-copies the current vault state so draft edits (e.g. typing character-by-character)
   * can be evaluated without polluting the committed session vault.
   */
  clone(): SessionVault {
    const copy = new SessionVault();
    for (const [val, ph] of this.valueToPlaceholder.entries()) {
      copy.valueToPlaceholder.set(val, ph);
    }
    for (const [ph, entry] of this.placeholderToEntry.entries()) {
      copy.placeholderToEntry.set(ph, { ...entry });
    }
    for (const [prefix, count] of this.prefixCounters.entries()) {
      copy.prefixCounters.set(prefix, count);
    }
    return copy;
  }
}
