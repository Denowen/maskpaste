import type { MatchSpan } from './types';

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;

  const counts = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REDACTED_MARKER_REGEX = /^\[?REDACTED_[A-Z0-9_]+_\d+\]?$/;
const FILE_PATH_EXT_REGEX =
  /\.(?:js|ts|tsx|jsx|mjs|cjs|json|yml|yaml|toml|md|txt|log|css|scss|html|svg|png|jpg|jpeg|webp|go|py|rs|java|rb|php|sh|env|lock|xml|sql|conf|cfg|ini)$/i;

function countCharClasses(token: string): number {
  let classes = 0;
  if (/[a-z]/.test(token)) classes++;
  if (/[A-Z]/.test(token)) classes++;
  if (/[0-9]/.test(token)) classes++;
  if (/[_/+=-]/.test(token)) classes++;
  return classes;
}

function isLikelyBenignToken(token: string, text: string, start: number): boolean {
  if (UUID_REGEX.test(token)) return true;
  if (REDACTED_MARKER_REGEX.test(token)) return true;

  // Skip URLs or path segments immediately following a scheme
  const prefix = text.slice(Math.max(0, start - 8), start);
  if (/https?:\/\/$/i.test(prefix) || prefix.endsWith('://')) return true;

  // Skip file paths like src/components/Header/index.tsx
  if (token.includes('/')) {
    const slashCount = (token.match(/\//g) ?? []).length;
    if (slashCount >= 2 && FILE_PATH_EXT_REGEX.test(token)) return true;
    // Skip paths starting with / or ./ that look like filesystem paths
    if (/^(?:\.?\/)(?:[a-z0-9._-]+\/)+[a-z0-9._-]+$/i.test(token) && !/[A-Z]{2,}/.test(token)) {
      return true;
    }
  }

  // Skip kebab-case prose identifiers made solely of lowercase letters and hyphens
  if (/^[a-z]+(?:-[a-z]+)+$/.test(token)) return true;

  // Skip snake_case identifiers made solely of letters and underscores without digits
  if (/^[A-Za-z]+(?:_[A-Za-z]+)+$/.test(token)) return true;

  // Skip repeated placeholder characters
  if (/^(.)\1{5,}$/.test(token)) return true;

  return false;
}

export function scanHighEntropyTokens(
  text: string,
  minLength = 20,
  threshold = 4.3,
): MatchSpan[] {
  const results: MatchSpan[] = [];
  const tokenRegex = /[A-Za-z0-9_/+=-]{20,256}/g;

  let match: RegExpExecArray | null;
  while ((match = tokenRegex.exec(text)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;

    if (raw.length < minLength) continue;
    if (isLikelyBenignToken(raw, text, start)) continue;
    if (countCharClasses(raw) < 3) continue;

    // Avoid splitting an already-redacted placeholder token
    if (start > 0 && text[start - 1] === '[' && text[end] === ']') continue;
    if (raw.startsWith('REDACTED_')) continue;

    // Pure lowercase/uppercase hex strings of 40 chars max out at 4.0 bits,
    // and anything below threshold is skipped.
    const entropy = shannonEntropy(raw);
    if (entropy < threshold) continue;

    const rounded = Math.round(entropy * 100) / 100;
    results.push({
      id: `high_entropy:${start}:${end}`,
      ruleId: 'high_entropy',
      ruleName: 'High-Entropy Token',
      category: 'high_entropy',
      placeholderPrefix: 'HIGH_ENTROPY',
      value: raw,
      start,
      end,
      line: 1, // Filled by detector
      column: 1, // Filled by detector
      confidence: 'medium',
      entropy: rounded,
    });
  }

  return results;
}
