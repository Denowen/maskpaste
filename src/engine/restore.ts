import type { RestoreResult, RestoreSegment } from './types';
import { SessionVault } from './vault';

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const GENERIC_PLACEHOLDER_SOURCE = '\\[REDACTED_[A-Z0-9_]+_\\d+\\]';

/**
 * Restores placeholders back to their original values in a single pass.
 * Keys are sorted longest-first to avoid prefix collisions, and single-pass
 * matching prevents double-replacement if a secret contains placeholder syntax.
 */
export function restoreText(text: string, vault: SessionVault): RestoreResult {
  if (!text) {
    return {
      restoredText: '',
      segments: [],
      restoredCount: 0,
      unknownPlaceholders: [],
    };
  }

  const knownKeys = vault
    .entries()
    .map((entry) => entry.placeholder)
    .sort((a, b) => b.length - a.length);

  const patternParts = knownKeys.map(escapeRegExp);
  patternParts.push(GENERIC_PLACEHOLDER_SOURCE);
  const combinedRegex = new RegExp(patternParts.join('|'), 'g');

  const segments: RestoreSegment[] = [];
  const unknownSet = new Set<string>();
  let restoredText = '';
  let restoredCount = 0;
  let cursor = 0;

  let match: RegExpExecArray | null;
  while ((match = combinedRegex.exec(text)) !== null) {
    const token = match[0];
    const start = match.index;

    if (start > cursor) {
      const plain = text.slice(cursor, start);
      segments.push({ type: 'text', text: plain });
      restoredText += plain;
    }

    const original = vault.getValue(token);
    if (original !== undefined) {
      segments.push({
        type: 'restored',
        text: original,
        placeholder: token,
      });
      restoredText += original;
      restoredCount++;
    } else {
      unknownSet.add(token);
      segments.push({ type: 'unknown', text: token });
      restoredText += token;
    }

    cursor = start + token.length;
  }

  if (cursor < text.length) {
    const tail = text.slice(cursor);
    segments.push({ type: 'text', text: tail });
    restoredText += tail;
  }

  return {
    restoredText,
    segments,
    restoredCount,
    unknownPlaceholders: Array.from(unknownSet),
  };
}
