export type SecretCategory =
  | 'private_key'
  | 'provider_key'
  | 'jwt'
  | 'auth_header'
  | 'connection_string'
  | 'env_secret'
  | 'email'
  | 'private_ip'
  | 'high_entropy'
  | 'custom';

export interface CategoryMeta {
  id: Exclude<SecretCategory, 'custom'>;
  label: string;
  description: string;
  defaultEnabled: boolean;
}

export interface RuleDefinition {
  id: string;
  name: string;
  category: Exclude<SecretCategory, 'custom' | 'high_entropy'>;
  placeholderPrefix: string;
  priority: number;
  pattern: RegExp;
  /** Capture group index to redact. Defaults to 0 (full match). */
  captureGroup?: number;
  /** When multiple alternative capture groups exist, pick the first non-empty one from this list. */
  captureGroups?: number[];
  confidence: 'high' | 'medium';
  filter?: (value: string, fullMatch: string) => boolean;
}

export interface CustomRegexRule {
  id: string;
  name: string;
  pattern: string;
  flags?: string;
  placeholderPrefix: string;
  enabled: boolean;
}

export interface MatchSpan {
  id: string;
  ruleId: string;
  ruleName: string;
  category: SecretCategory;
  placeholderPrefix: string;
  value: string;
  start: number;
  end: number;
  line: number;
  column: number;
  confidence: 'high' | 'medium';
  entropy?: number;
}

export interface DetectOptions {
  enabledCategories: Record<SecretCategory, boolean>;
  customValues: string[];
  customRules: CustomRegexRule[];
  entropyThreshold?: number;
  entropyMinLength?: number;
}

export type RedactedSegment =
  | { type: 'text'; text: string }
  | {
      type: 'placeholder';
      text: string;
      matchId: string;
      category: SecretCategory;
      ruleName: string;
    };

export interface RedactResult {
  redactedText: string;
  segments: RedactedSegment[];
  matches: MatchSpan[];
  activeMatchIds: Set<string>;
  placeholderByMatchId: Map<string, string>;
  uniqueSecretCount: number;
  maskedOccurrenceCount: number;
}

export type RestoreSegment =
  | { type: 'text'; text: string }
  | { type: 'restored'; text: string; placeholder: string }
  | { type: 'unknown'; text: string };

export interface RestoreResult {
  restoredText: string;
  segments: RestoreSegment[];
  restoredCount: number;
  unknownPlaceholders: string[];
}

export interface VaultEntry {
  placeholder: string;
  value: string;
  ruleName: string;
  category: SecretCategory;
}
