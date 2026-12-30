import { scanHighEntropyTokens } from './entropy';
import { BUILT_IN_RULES } from './rules';
import type { DetectOptions, MatchSpan, RuleDefinition } from './types';

type RegExpIndicesArray = Array<[number, number] | undefined>;
type RegExpExecWithIndices = RegExpExecArray & { indices?: RegExpIndicesArray };

function buildLineOffsets(text: string): number[] {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10 /* \n */) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

function offsetToLineCol(
  lineOffsets: number[],
  index: number,
): { line: number; column: number } {
  let lo = 0;
  let hi = lineOffsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineOffsets[mid] <= index) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIndex = Math.max(0, hi);
  return {
    line: lineIndex + 1,
    column: index - lineOffsets[lineIndex] + 1,
  };
}

function ensureGlobalIndicesFlags(baseFlags: string): string {
  let flags = baseFlags.replace(/[gy]/g, '');
  if (!flags.includes('g')) flags += 'g';
  if (!flags.includes('d')) flags += 'd';
  return flags;
}

function runRule(
  text: string,
  rule: RuleDefinition,
): Array<Omit<MatchSpan, 'line' | 'column' | 'id'> & { priority: number }> {
  const found: Array<
    Omit<MatchSpan, 'line' | 'column' | 'id'> & { priority: number }
  > = [];

  const flags = ensureGlobalIndicesFlags(rule.pattern.flags);
  const regex = new RegExp(rule.pattern.source, flags);

  let match: RegExpExecWithIndices | null;
  while ((match = regex.exec(text) as RegExpExecWithIndices | null) !== null) {
    if (match[0].length === 0) {
      regex.lastIndex++;
      continue;
    }

    let targetGroup = 0;
    if (rule.captureGroups && rule.captureGroups.length > 0) {
      const picked = rule.captureGroups.find(
        (g) => typeof match![g] === 'string' && match![g].length > 0,
      );
      if (picked === undefined) continue;
      targetGroup = picked;
    } else if (typeof rule.captureGroup === 'number') {
      targetGroup = rule.captureGroup;
    }

    const value = match[targetGroup];
    if (!value) continue;

    const range = match.indices?.[targetGroup];
    const start = range ? range[0] : match.index + match[0].indexOf(value);
    const end = range ? range[1] : start + value.length;

    if (start < 0 || end <= start) continue;

    // Never redact already-redacted placeholder markers
    if (/^\[REDACTED_[A-Z0-9_]+_\d+\]$/.test(value.trim())) continue;

    if (rule.filter && !rule.filter(value, match[0])) continue;

    found.push({
      ruleId: rule.id,
      ruleName: rule.name,
      category: rule.category,
      placeholderPrefix: rule.placeholderPrefix,
      value,
      start,
      end,
      confidence: rule.confidence,
      priority: rule.priority,
    });
  }

  return found;
}

function findLiteralCustomValues(
  text: string,
  values: string[],
): Array<Omit<MatchSpan, 'line' | 'column' | 'id'> & { priority: number }> {
  const results: Array<
    Omit<MatchSpan, 'line' | 'column' | 'id'> & { priority: number }
  > = [];
  const seenValues = new Set<string>();

  for (const rawValue of values) {
    const needle = rawValue.trim();
    if (!needle || seenValues.has(needle)) continue;
    seenValues.add(needle);

    let fromIndex = 0;
    while (fromIndex <= text.length - needle.length) {
      const idx = text.indexOf(needle, fromIndex);
      if (idx === -1) break;
      results.push({
        ruleId: 'custom_literal',
        ruleName: 'Custom Secret',
        category: 'custom',
        placeholderPrefix: 'CUSTOM',
        value: needle,
        start: idx,
        end: idx + needle.length,
        confidence: 'high',
        priority: 80,
      });
      fromIndex = idx + needle.length;
    }
  }

  return results;
}

export function detectSecrets(text: string, options: DetectOptions): MatchSpan[] {
  if (!text) return [];

  const candidates: Array<
    Omit<MatchSpan, 'line' | 'column' | 'id'> & { priority: number }
  > = [];

  // 1. Built-in deterministic rules
  for (const rule of BUILT_IN_RULES) {
    if (!options.enabledCategories[rule.category]) continue;
    candidates.push(...runRule(text, rule));
  }

  // 2. User-defined custom regex rules (priority 65)
  if (options.enabledCategories.custom !== false) {
    for (const customRule of options.customRules) {
      if (!customRule.enabled || !customRule.pattern) continue;
      let compiled: RegExp;
      try {
        compiled = new RegExp(
          customRule.pattern,
          ensureGlobalIndicesFlags(customRule.flags ?? ''),
        );
      } catch {
        // Ignore invalid user regex gracefully
        continue;
      }

      const syntheticRule: RuleDefinition = {
        id: `custom_regex_${customRule.id}`,
        name: customRule.name || 'Custom Rule',
        category: 'env_secret', // Placeholder cast overwritten below
        placeholderPrefix: customRule.placeholderPrefix || 'CUSTOM',
        priority: 65,
        pattern: compiled,
        confidence: 'high',
      };

      const matches = runRule(text, syntheticRule);
      for (const m of matches) {
        candidates.push({ ...m, category: 'custom' });
      }
    }

    // 3. Literal custom values (priority 80)
    candidates.push(...findLiteralCustomValues(text, options.customValues));
  }

  // 4. Optional high-entropy token scanner (priority 20)
  if (options.enabledCategories.high_entropy) {
    const entropyMatches = scanHighEntropyTokens(
      text,
      options.entropyMinLength ?? 20,
      options.entropyThreshold ?? 4.3,
    );
    for (const em of entropyMatches) {
      candidates.push({
        ruleId: em.ruleId,
        ruleName: em.ruleName,
        category: em.category,
        placeholderPrefix: em.placeholderPrefix,
        value: em.value,
        start: em.start,
        end: em.end,
        confidence: em.confidence,
        entropy: em.entropy,
        priority: 20,
      });
    }
  }

  // Deterministic overlap resolution:
  // Higher priority wins -> longer span wins -> earlier start wins
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: typeof candidates = [];
  for (const cand of candidates) {
    let overlaps = false;
    for (const existing of accepted) {
      if (cand.start < existing.end && cand.end > existing.start) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  // Sort in reading order and attach line/column metadata
  accepted.sort((a, b) => a.start - b.start);
  const lineOffsets = buildLineOffsets(text);

  return accepted.map((span) => {
    const { line, column } = offsetToLineCol(lineOffsets, span.start);
    return {
      id: `${span.ruleId}:${span.start}:${span.end}`,
      ruleId: span.ruleId,
      ruleName: span.ruleName,
      category: span.category,
      placeholderPrefix: span.placeholderPrefix,
      value: span.value,
      start: span.start,
      end: span.end,
      line,
      column,
      confidence: span.confidence,
      entropy: span.entropy,
    };
  });
}
