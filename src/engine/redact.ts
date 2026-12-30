import type { MatchSpan, RedactedSegment, RedactResult } from './types';
import { SessionVault } from './vault';

export function redactText(
  text: string,
  matches: MatchSpan[],
  excludedMatchIds: Set<string>,
  vault: SessionVault,
): RedactResult {
  const sorted = [...matches].sort((a, b) => a.start - b.start);
  const segments: RedactedSegment[] = [];
  const activeMatchIds = new Set<string>();
  const placeholderByMatchId = new Map<string, string>();
  const uniquePlaceholders = new Set<string>();

  let cursor = 0;
  let redactedText = '';

  for (const match of sorted) {
    // Always record the placeholder assignment so UI review rows show what it would map to
    if (excludedMatchIds.has(match.id)) {
      continue;
    }

    if (match.start < cursor) continue;

    if (match.start > cursor) {
      const plain = text.slice(cursor, match.start);
      segments.push({ type: 'text', text: plain });
      redactedText += plain;
    }

    const placeholder = vault.getOrCreatePlaceholder(
      match.value,
      match.placeholderPrefix,
      { ruleName: match.ruleName, category: match.category },
    );

    activeMatchIds.add(match.id);
    placeholderByMatchId.set(match.id, placeholder);
    uniquePlaceholders.add(placeholder);

    segments.push({
      type: 'placeholder',
      text: placeholder,
      matchId: match.id,
      category: match.category,
      ruleName: match.ruleName,
    });
    redactedText += placeholder;
    cursor = match.end;
  }

  if (cursor < text.length) {
    const tail = text.slice(cursor);
    segments.push({ type: 'text', text: tail });
    redactedText += tail;
  }

  return {
    redactedText,
    segments,
    matches: sorted,
    activeMatchIds,
    placeholderByMatchId,
    uniqueSecretCount: uniquePlaceholders.size,
    maskedOccurrenceCount: activeMatchIds.size,
  };
}
