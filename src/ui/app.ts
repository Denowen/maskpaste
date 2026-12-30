import {
  CATEGORY_LIST,
  EXAMPLE_PRESETS,
  SessionVault,
  detectSecrets,
  redactText,
  restoreText,
  type CustomRegexRule,
  type MatchSpan,
  type RedactResult,
  type RestoreResult,
  type SecretCategory,
} from '../engine';
import {
  maskSecretPreview,
  renderRedactedSegments,
  renderRestoreSegments,
} from './highlight';
import { ICONS } from './icons';

type ActiveTab = 'redact' | 'restore';
type ThemeMode = 'dark' | 'light';

interface AppState {
  activeTab: ActiveTab;
  theme: ThemeMode;
  rawInput: string;
  restoreInput: string;
  enabledCategories: Record<SecretCategory, boolean>;
  excludedMatchIds: Set<string>;
  revealedMatchIds: Set<string>;
  revealedVaultPlaceholders: Set<string>;
  customValues: string[];
  customRules: CustomRegexRule[];
  redactHighlight: boolean;
  restoreHighlight: boolean;
  vaultExpanded: boolean;
  lastRedactResult: RedactResult | null;
  lastRestoreResult: RestoreResult | null;
  lastMatches: MatchSpan[];
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setIcon(target: HTMLElement, svg: string): void {
  // Only called with fixed compile-time strings from ICONS.
  target.innerHTML = svg;
}

function countLines(text: string): number {
  if (!text) return 0;
  let count = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count++;
  }
  return count;
}

function createInitialCategories(): Record<SecretCategory, boolean> {
  const map: Record<SecretCategory, boolean> = {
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
  for (const cat of CATEGORY_LIST) {
    map[cat.id] = cat.defaultEnabled;
  }
  return map;
}

function getActiveCspContent(): string | null {
  const meta = document.querySelector<HTMLMetaElement>(
    'meta[http-equiv="Content-Security-Policy"]',
  );
  return meta?.content?.trim() || null;
}

function countExternalResources(): { total: number; external: number } {
  if (typeof performance === 'undefined' || !performance.getEntriesByType) {
    return { total: 0, external: 0 };
  }
  const entries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
  let external = 0;
  const origin = window.location.origin;
  for (const entry of entries) {
    if (!entry.name.startsWith(origin) && !entry.name.startsWith('data:')) {
      external++;
    }
  }
  return { total: entries.length, external };
}

function getStorageAudit(): {
  localKeys: number;
  sessionKeys: number;
  cookiesPresent: boolean;
} {
  let localKeys = 0;
  let sessionKeys = 0;
  let cookiesPresent = false;
  try {
    localKeys = window.localStorage.length;
  } catch {
    localKeys = 0;
  }
  try {
    sessionKeys = window.sessionStorage.length;
  } catch {
    sessionKeys = 0;
  }
  try {
    cookiesPresent = document.cookie.trim().length > 0;
  } catch {
    cookiesPresent = false;
  }
  return { localKeys, sessionKeys, cookiesPresent };
}

export function mountApp(root: HTMLElement): void {
  // pinnedVault holds committed mappings across pastes/clears in this session.
  // activeVault is cloned from pinnedVault on each redact pass so character-by-character
  // typing never pollutes the committed session vault.
  let pinnedVault = new SessionVault();
  let activeVault = new SessionVault();
  let redactDebounceTimer: number | undefined;

  const cancelRedactDebounce = (): void => {
    if (redactDebounceTimer !== undefined) {
      window.clearTimeout(redactDebounceTimer);
      redactDebounceTimer = undefined;
    }
  };

  const commitActiveVault = (): void => {
    cancelRedactDebounce();
    pinnedVault = activeVault.clone();
  };

  const prefersLight =
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-color-scheme: light)').matches;

  const state: AppState = {
    activeTab: 'redact',
    theme: prefersLight ? 'light' : 'dark',
    rawInput: '',
    restoreInput: '',
    enabledCategories: createInitialCategories(),
    excludedMatchIds: new Set(),
    revealedMatchIds: new Set(),
    revealedVaultPlaceholders: new Set(),
    customValues: [],
    customRules: [],
    redactHighlight: true,
    restoreHighlight: true,
    vaultExpanded: true,
    lastRedactResult: null,
    lastRestoreResult: null,
    lastMatches: [],
  };

  document.documentElement.setAttribute('data-theme', state.theme);

  // ── Root Layout ──────────────────────────────────────────────────────────
  const shell = el('div', 'app-shell');

  // Toast
  const toast = el('div', 'toast');
  toast.setAttribute('role', 'status');
  toast.setAttribute('aria-live', 'polite');
  let toastTimer: number | undefined;
  function showToast(message: string): void {
    toast.textContent = message;
    toast.classList.add('toast--visible');
    if (toastTimer !== undefined) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      toast.classList.remove('toast--visible');
    }, 2200);
  }

  // ── Header ───────────────────────────────────────────────────────────────
  const header = el('header', 'topbar');
  const brandGroup = el('div', 'brand-group');

  const brand = el('div', 'brand');
  const brandIcon = el('span', 'brand-icon');
  setIcon(brandIcon, ICONS.shieldCheck);
  brand.append(brandIcon, el('span', undefined, 'MaskPaste'));
  const versionPill = el('span', 'version-pill', 'v0.1.0');

  const proofBadge = el('button', 'proof-badge');
  proofBadge.type = 'button';
  proofBadge.title = 'Inspect live CSP policy, storage audit, and zero-network proof';
  const proofDot = el('span', 'proof-dot');
  const proofBadgeText = el('span');
  const updateProofBadge = (): void => {
    const { external } = countExternalResources();
    const hasCsp = Boolean(getActiveCspContent());
    proofBadgeText.textContent = hasCsp
      ? `Network: ${external} · CSP connect-src 'none' · RAM Only`
      : `Network: ${external} · RAM Only (dev mode)`;
  };
  updateProofBadge();
  proofBadge.append(proofDot, proofBadgeText);
  proofBadge.addEventListener('click', () => openSecurityModal());

  brandGroup.append(brand, versionPill, proofBadge);

  const topbarActions = el('div', 'topbar-actions');

  const exampleSelect = el('select', 'select-control');
  exampleSelect.setAttribute('aria-label', 'Load example snippet');
  const defaultOpt = el('option', undefined, 'Load example…');
  defaultOpt.value = '';
  exampleSelect.appendChild(defaultOpt);
  for (const preset of EXAMPLE_PRESETS) {
    const opt = el('option', undefined, preset.label);
    opt.value = preset.id;
    exampleSelect.appendChild(opt);
  }
  exampleSelect.addEventListener('change', () => {
    const id = exampleSelect.value;
    if (!id) return;
    const preset = EXAMPLE_PRESETS.find((p) => p.id === id);
    if (preset) {
      if (state.rawInput.trim()) commitActiveVault();
      cancelRedactDebounce();
      state.rawInput = preset.content;
      state.excludedMatchIds.clear();
      state.revealedMatchIds.clear();
      rawTextarea.value = preset.content;
      state.activeTab = 'redact';
      renderAll();
      showToast(`Loaded "${preset.label}"`);
    }
    exampleSelect.value = '';
  });

  const themeBtn = el('button', 'btn btn-icon');
  themeBtn.type = 'button';
  themeBtn.title = 'Toggle light/dark theme';
  themeBtn.setAttribute('aria-label', 'Toggle light/dark theme');
  const syncThemeIcon = (): void => {
    setIcon(themeBtn, state.theme === 'dark' ? ICONS.sun : ICONS.moon);
  };
  syncThemeIcon();
  themeBtn.addEventListener('click', () => {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    syncThemeIcon();
  });

  const clearSessionBtn = el('button', 'btn btn-danger-ghost');
  clearSessionBtn.type = 'button';
  const clearSessionIcon = el('span');
  setIcon(clearSessionIcon, ICONS.trash);
  const clearSessionLabel = el('span', undefined, 'Clear Session');
  const clearSessionCount = el('span', 'count-badge', '0');
  clearSessionBtn.append(clearSessionIcon, clearSessionLabel, clearSessionCount);
  clearSessionBtn.addEventListener('click', () => {
    cancelRedactDebounce();
    pinnedVault.clear();
    activeVault.clear();
    state.rawInput = '';
    state.restoreInput = '';
    state.excludedMatchIds.clear();
    state.revealedMatchIds.clear();
    state.revealedVaultPlaceholders.clear();
    state.customValues = [];
    rawTextarea.value = '';
    restoreTextarea.value = '';
    renderAll();
    showToast('Session vault and inputs wiped from memory');
  });

  topbarActions.append(exampleSelect, themeBtn, clearSessionBtn);
  header.append(brandGroup, topbarActions);

  // ── Tabs Row ─────────────────────────────────────────────────────────────
  const tabsRow = el('div', 'tabs-row');
  const tabs = el('div', 'tabs');
  tabs.setAttribute('role', 'tablist');

  const redactTabBtn = el('button', 'tab-btn tab-btn--active');
  redactTabBtn.type = 'button';
  redactTabBtn.setAttribute('role', 'tab');
  const redactTabBadge = el('span', 'count-badge count-badge--amber', '0');
  redactTabBtn.append(el('span', undefined, '1. Redact (Before AI)'), redactTabBadge);
  redactTabBtn.addEventListener('click', () => {
    cancelRedactDebounce();
    state.activeTab = 'redact';
    renderAll();
  });

  const restoreTabBtn = el('button', 'tab-btn');
  restoreTabBtn.type = 'button';
  restoreTabBtn.setAttribute('role', 'tab');
  const restoreTabBadge = el('span', 'count-badge count-badge--accent', '0');
  restoreTabBtn.append(el('span', undefined, '2. Restore (After AI)'), restoreTabBadge);
  restoreTabBtn.addEventListener('click', () => {
    if (state.rawInput.trim()) commitActiveVault();
    cancelRedactDebounce();
    state.activeTab = 'restore';
    renderAll();
  });

  tabs.append(redactTabBtn, restoreTabBtn);

  const sessionStatus = el('div', 'session-status');
  const lockIcon = el('span');
  setIcon(lockIcon, ICONS.lock);
  const sessionStatusText = el('span', undefined, 'Vault in RAM only · wiped on refresh');
  sessionStatus.append(lockIcon, sessionStatusText);

  tabsRow.append(tabs, sessionStatus);

  // ── Redact View ──────────────────────────────────────────────────────────
  const redactView = el('div', 'view-stack');

  // Category filter bar
  const controlsBar = el('div', 'controls-bar');
  const chipsList = el('div', 'chips-list');
  const chipButtons = new Map<SecretCategory, HTMLButtonElement>();

  for (const cat of CATEGORY_LIST) {
    const chip = el('button', 'chip');
    chip.type = 'button';
    chip.title = cat.description;
    chip.append(el('span', 'chip-dot'), el('span', undefined, cat.label));
    chip.addEventListener('click', () => {
      state.enabledCategories[cat.id] = !state.enabledCategories[cat.id];
      renderAll();
    });
    chipButtons.set(cat.id, chip);
    chipsList.appendChild(chip);
  }

  const customRulesBtn = el('button', 'btn btn-sm');
  customRulesBtn.type = 'button';
  const customRulesIcon = el('span');
  setIcon(customRulesIcon, ICONS.sliders);
  const customRulesLabel = el('span', undefined, 'Custom Rules');
  const customRulesCount = el('span', 'count-badge', '0');
  customRulesBtn.append(customRulesIcon, customRulesLabel, customRulesCount);
  customRulesBtn.addEventListener('click', () => openRulesModal());

  controlsBar.append(chipsList, customRulesBtn);

  // Safety disclaimer banner
  const disclaimer = el('div', 'notice-banner');
  const disclaimerIcon = el('span');
  setIcon(disclaimerIcon, ICONS.warning);
  const disclaimerText = el('div');
  const disclaimerStrong = el('strong', undefined, 'Review before pasting: ');
  disclaimerText.append(
    disclaimerStrong,
    document.createTextNode(
      'Regex detection is deterministic and runs 100% locally, but cannot guarantee catching every unusual secret format. Check the highlighted output and add custom secrets below if needed.',
    ),
  );
  disclaimer.append(disclaimerIcon, disclaimerText);

  // Split panes
  const redactGrid = el('div', 'workspace-grid');

  // Raw Input Pane
  const rawPane = el('section', 'pane');
  const rawHeader = el('div', 'pane-header');
  rawHeader.appendChild(el('span', 'pane-title', 'Raw Input (cURL, logs, .env, JSON, YAML)'));
  const rawActions = el('div', 'pane-actions');

  const pasteRawBtn = el('button', 'btn btn-sm');
  pasteRawBtn.type = 'button';
  const pasteRawIcon = el('span');
  setIcon(pasteRawIcon, ICONS.paste);
  pasteRawBtn.append(pasteRawIcon, el('span', undefined, 'Paste'));
  pasteRawBtn.addEventListener('click', async () => {
    try {
      const clip = await navigator.clipboard.readText();
      cancelRedactDebounce();
      state.rawInput = clip;
      state.excludedMatchIds.clear();
      rawTextarea.value = clip;
      renderAll();
      showToast('Pasted from clipboard');
    } catch {
      showToast('Clipboard read blocked — press Ctrl+V inside the box');
      rawTextarea.focus();
    }
  });

  const clearRawBtn = el('button', 'btn btn-sm');
  clearRawBtn.type = 'button';
  clearRawBtn.textContent = 'Clear';
  clearRawBtn.addEventListener('click', () => {
    // Commit current mappings so clearing Raw Input keeps them available for Restore.
    if (state.rawInput.trim()) commitActiveVault();
    cancelRedactDebounce();
    state.rawInput = '';
    state.excludedMatchIds.clear();
    state.revealedMatchIds.clear();
    rawTextarea.value = '';
    renderAll();
  });

  rawActions.append(pasteRawBtn, clearRawBtn);
  rawHeader.appendChild(rawActions);

  const rawTextarea = el('textarea', 'editor-textarea');
  rawTextarea.spellcheck = false;
  rawTextarea.setAttribute('aria-label', 'Raw sensitive text input');
  rawTextarea.placeholder =
    'Paste cURL commands, server logs, .env configs, JSON, or YAML here…\n\nEverything stays in your browser RAM. Nothing is ever sent over the network.';
  rawTextarea.addEventListener('input', () => {
    state.rawInput = rawTextarea.value;
    rawStats.textContent = `${countLines(state.rawInput)} lines · ${state.rawInput.length} chars`;
    cancelRedactDebounce();
    redactDebounceTimer = window.setTimeout(() => {
      redactDebounceTimer = undefined;
      renderAll();
    }, 120);
  });

  const rawFooter = el('div', 'pane-footer');
  const rawStats = el('span', undefined, '0 lines · 0 chars');
  const rawHint = el('span', undefined, 'Identical secrets reuse the same placeholder');
  rawFooter.append(rawStats, rawHint);
  rawPane.append(rawHeader, rawTextarea, rawFooter);

  // Redacted Output Pane
  const redactedPane = el('section', 'pane');
  const redactedHeader = el('div', 'pane-header');
  redactedHeader.appendChild(el('span', 'pane-title', 'Redacted Output (Safe for AI)'));
  const redactedActions = el('div', 'pane-actions');

  const toggleRedactHighlightBtn = el('button', 'btn btn-sm');
  toggleRedactHighlightBtn.type = 'button';
  toggleRedactHighlightBtn.addEventListener('click', () => {
    state.redactHighlight = !state.redactHighlight;
    renderAll();
  });

  const copyRedactedBtn = el('button', 'btn btn-sm btn-primary');
  copyRedactedBtn.type = 'button';
  const copyRedactedIcon = el('span');
  setIcon(copyRedactedIcon, ICONS.copy);
  const copyRedactedLabel = el('span', undefined, 'Copy Redacted');
  copyRedactedBtn.append(copyRedactedIcon, copyRedactedLabel);
  copyRedactedBtn.addEventListener('click', async () => {
    if (redactDebounceTimer !== undefined) {
      cancelRedactDebounce();
      renderAll();
    }
    const out = state.lastRedactResult?.redactedText ?? '';
    if (!out) return;
    commitActiveVault();
    await copyToClipboard(out, 'Redacted output copied — safe to paste into AI');
    setIcon(copyRedactedIcon, ICONS.check);
    copyRedactedLabel.textContent = 'Copied!';
    window.setTimeout(() => {
      setIcon(copyRedactedIcon, ICONS.copy);
      copyRedactedLabel.textContent = 'Copy Redacted';
    }, 1500);
  });

  redactedActions.append(toggleRedactHighlightBtn, copyRedactedBtn);
  redactedHeader.appendChild(redactedActions);

  const redactedPreview = el('pre', 'preview-surface');
  redactedPreview.setAttribute('aria-label', 'Redacted output preview');

  const redactedFooter = el('div', 'pane-footer');
  const redactedStats = el('span', undefined, '0 masked · 0 unique');
  const sendToRestoreBtn = el('button', 'btn btn-sm');
  sendToRestoreBtn.type = 'button';
  const arrowIcon = el('span');
  setIcon(arrowIcon, ICONS.arrowRight);
  sendToRestoreBtn.append(el('span', undefined, 'Go to Restore'), arrowIcon);
  sendToRestoreBtn.addEventListener('click', () => {
    if (state.rawInput.trim()) commitActiveVault();
    cancelRedactDebounce();
    state.activeTab = 'restore';
    renderAll();
  });
  redactedFooter.append(redactedStats, sendToRestoreBtn);
  redactedPane.append(redactedHeader, redactedPreview, redactedFooter);

  redactGrid.append(rawPane, redactedPane);

  // Human Review & Custom Secrets Card
  const reviewCard = el('section', 'section-card');
  const reviewHeader = el('div', 'section-header');
  const reviewTitle = el('h2', 'section-title', 'Detected Matches & Human Review');
  const reviewHeaderActions = el('div', 'pane-actions');
  const selectAllBtn = el('button', 'btn btn-sm', 'Select All');
  selectAllBtn.type = 'button';
  selectAllBtn.addEventListener('click', () => {
    state.excludedMatchIds.clear();
    renderAll();
  });
  const excludeAllBtn = el('button', 'btn btn-sm', 'Exclude All');
  excludeAllBtn.type = 'button';
  excludeAllBtn.addEventListener('click', () => {
    for (const m of state.lastMatches) {
      state.excludedMatchIds.add(m.id);
    }
    renderAll();
  });
  reviewHeaderActions.append(selectAllBtn, excludeAllBtn);
  reviewHeader.append(reviewTitle, reviewHeaderActions);

  // Add Custom Secret bar
  const customSecretBar = el('div', 'custom-secret-bar');
  const customSecretForm = el('form', 'custom-secret-form');
  const customSecretInput = el('input', 'text-input');
  customSecretInput.type = 'text';
  customSecretInput.placeholder = 'Add custom secret or internal word to mask…';
  customSecretInput.setAttribute('aria-label', 'Custom secret literal to mask');
  const customSecretAddBtn = el('button', 'btn btn-sm');
  customSecretAddBtn.type = 'submit';
  const plusIcon = el('span');
  setIcon(plusIcon, ICONS.plus);
  customSecretAddBtn.append(plusIcon, el('span', undefined, 'Add'));
  customSecretForm.append(customSecretInput, customSecretAddBtn);
  customSecretForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const val = customSecretInput.value.trim();
    if (!val) return;
    if (!state.customValues.includes(val)) {
      state.customValues.push(val);
      showToast('Added custom secret to redactor');
    }
    customSecretInput.value = '';
    renderAll();
  });

  const customChipsWrap = el('div', 'custom-chips');
  customSecretBar.append(customSecretForm, customChipsWrap);

  const reviewTableWrap = el('div', 'table-wrap');
  reviewCard.append(reviewHeader, customSecretBar, reviewTableWrap);

  redactView.append(controlsBar, disclaimer, redactGrid, reviewCard);

  // ── Restore View ─────────────────────────────────────────────────────────
  const restoreView = el('div', 'view-stack');

  const restoreInfoBanner = el('div', 'notice-banner notice-banner--info');
  const restoreInfoIcon = el('span');
  setIcon(restoreInfoIcon, ICONS.lock);
  const restoreInfoText = el('div');
  restoreInfoText.textContent =
    'Paste the AI response containing [REDACTED_...] placeholders below. MaskPaste restores original values locally using your in-memory session vault — longest placeholders first, in a single pass.';
  restoreInfoBanner.append(restoreInfoIcon, restoreInfoText);

  const unknownBanner = el('div', 'notice-banner hidden');
  const unknownIcon = el('span');
  setIcon(unknownIcon, ICONS.warning);
  const unknownText = el('div');
  unknownBanner.append(unknownIcon, unknownText);

  const restoreGrid = el('div', 'workspace-grid');

  // Restore Input Pane
  const restoreInPane = el('section', 'pane');
  const restoreInHeader = el('div', 'pane-header');
  restoreInHeader.appendChild(el('span', 'pane-title', 'AI Response (with placeholders)'));
  const restoreInActions = el('div', 'pane-actions');

  const pasteRestoreBtn = el('button', 'btn btn-sm');
  pasteRestoreBtn.type = 'button';
  const pasteRestoreIcon = el('span');
  setIcon(pasteRestoreIcon, ICONS.paste);
  pasteRestoreBtn.append(pasteRestoreIcon, el('span', undefined, 'Paste'));
  pasteRestoreBtn.addEventListener('click', async () => {
    try {
      const clip = await navigator.clipboard.readText();
      state.restoreInput = clip;
      restoreTextarea.value = clip;
      renderAll();
      showToast('Pasted AI response');
    } catch {
      showToast('Clipboard read blocked — press Ctrl+V inside the box');
      restoreTextarea.focus();
    }
  });

  const testRoundtripBtn = el('button', 'btn btn-sm');
  testRoundtripBtn.type = 'button';
  testRoundtripBtn.title = 'Copy current redacted output into this box to verify round-trip restore';
  testRoundtripBtn.textContent = 'Test Redacted Output';
  testRoundtripBtn.addEventListener('click', () => {
    if (redactDebounceTimer !== undefined) {
      cancelRedactDebounce();
      renderAll();
    }
    const out = state.lastRedactResult?.redactedText ?? '';
    if (!out) {
      showToast('Redact some text in Tab 1 first');
      return;
    }
    commitActiveVault();
    state.restoreInput = out;
    restoreTextarea.value = out;
    renderAll();
    showToast('Loaded current redacted output for round-trip check');
  });

  const clearRestoreBtn = el('button', 'btn btn-sm', 'Clear');
  clearRestoreBtn.type = 'button';
  clearRestoreBtn.addEventListener('click', () => {
    state.restoreInput = '';
    restoreTextarea.value = '';
    renderAll();
  });

  restoreInActions.append(pasteRestoreBtn, testRoundtripBtn, clearRestoreBtn);
  restoreInHeader.appendChild(restoreInActions);

  const restoreTextarea = el('textarea', 'editor-textarea');
  restoreTextarea.spellcheck = false;
  restoreTextarea.setAttribute('aria-label', 'AI response input with placeholders');
  restoreTextarea.placeholder =
    'Paste the response from ChatGPT, Claude, or Gemini containing [REDACTED_...] placeholders…';
  restoreTextarea.addEventListener('input', () => {
    state.restoreInput = restoreTextarea.value;
    renderAll();
  });

  const restoreInFooter = el('div', 'pane-footer');
  const restoreInStats = el('span', undefined, '0 lines · 0 chars');
  restoreInFooter.append(restoreInStats);
  restoreInPane.append(restoreInHeader, restoreTextarea, restoreInFooter);

  // Restore Output Pane
  const restoreOutPane = el('section', 'pane');
  const restoreOutHeader = el('div', 'pane-header');
  restoreOutHeader.appendChild(el('span', 'pane-title', 'Restored Output (Local Only)'));
  const restoreOutActions = el('div', 'pane-actions');

  const toggleRestoreHighlightBtn = el('button', 'btn btn-sm');
  toggleRestoreHighlightBtn.type = 'button';
  toggleRestoreHighlightBtn.addEventListener('click', () => {
    state.restoreHighlight = !state.restoreHighlight;
    renderAll();
  });

  const copyRestoredBtn = el('button', 'btn btn-sm btn-primary');
  copyRestoredBtn.type = 'button';
  const copyRestoredIcon = el('span');
  setIcon(copyRestoredIcon, ICONS.copy);
  const copyRestoredLabel = el('span', undefined, 'Copy Restored');
  copyRestoredBtn.append(copyRestoredIcon, copyRestoredLabel);
  copyRestoredBtn.addEventListener('click', async () => {
    const out = state.lastRestoreResult?.restoredText ?? '';
    if (!out) return;
    await copyToClipboard(out, 'Restored output copied to clipboard');
    setIcon(copyRestoredIcon, ICONS.check);
    copyRestoredLabel.textContent = 'Copied!';
    window.setTimeout(() => {
      setIcon(copyRestoredIcon, ICONS.copy);
      copyRestoredLabel.textContent = 'Copy Restored';
    }, 1500);
  });

  restoreOutActions.append(toggleRestoreHighlightBtn, copyRestoredBtn);
  restoreOutHeader.appendChild(restoreOutActions);

  const restorePreview = el('pre', 'preview-surface');
  restorePreview.setAttribute('aria-label', 'Restored output preview');

  const restoreOutFooter = el('div', 'pane-footer');
  const restoreOutStats = el('span', undefined, '0 restored · 0 unknown');
  restoreOutFooter.append(restoreOutStats);
  restoreOutPane.append(restoreOutHeader, restorePreview, restoreOutFooter);

  restoreGrid.append(restoreInPane, restoreOutPane);

  // Collapsible Session Vault Panel
  const vaultCard = el('section', 'section-card');
  const vaultHeader = el('div', 'section-header');
  const vaultTitle = el('h2', 'section-title', 'In-Memory Session Vault');
  const vaultHeaderActions = el('div', 'pane-actions');
  const vaultToggleBtn = el('button', 'btn btn-sm');
  vaultToggleBtn.type = 'button';
  vaultToggleBtn.addEventListener('click', () => {
    state.vaultExpanded = !state.vaultExpanded;
    renderVault();
  });
  vaultHeaderActions.append(vaultToggleBtn);
  vaultHeader.append(vaultTitle, vaultHeaderActions);
  const vaultBody = el('div', 'table-wrap');
  vaultCard.append(vaultHeader, vaultBody);

  restoreView.append(restoreInfoBanner, unknownBanner, restoreGrid, vaultCard);

  // ── Footer ───────────────────────────────────────────────────────────────
  const footer = el('footer', 'app-footer');
  footer.append(
    el('span', undefined, 'MaskPaste · Zero runtime dependencies · Zero telemetry · MIT License'),
    el('span', undefined, 'Tip: Open DevTools → Network tab to confirm 0 outbound requests'),
  );

  shell.append(header, tabsRow, redactView, restoreView, footer, toast);
  root.replaceChildren(shell);

  // ── Helpers ──────────────────────────────────────────────────────────────
  async function copyToClipboard(text: string, msg: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      showToast(msg);
    } catch {
      // Fallback for restricted clipboard contexts
      const ta = el('textarea', 'copy-fallback');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        showToast(msg);
      } catch {
        showToast('Could not copy automatically — select text and press Ctrl+C');
      }
      ta.remove();
    }
  }

  // ── Render Functions ─────────────────────────────────────────────────────
  function renderCustomChips(): void {
    const nodes: HTMLElement[] = [];
    for (const val of state.customValues) {
      const chip = el('span', 'custom-chip');
      chip.appendChild(el('span', undefined, maskSecretPreview(val)));
      chip.title = 'Custom literal secret';
      const rmBtn = el('button');
      rmBtn.type = 'button';
      rmBtn.setAttribute('aria-label', 'Remove custom secret');
      setIcon(rmBtn, ICONS.close);
      rmBtn.addEventListener('click', () => {
        state.customValues = state.customValues.filter((v) => v !== val);
        renderAll();
      });
      chip.appendChild(rmBtn);
      nodes.push(chip);
    }
    customChipsWrap.replaceChildren(...nodes);
  }

  function renderReviewTable(result: RedactResult): void {
    if (result.matches.length === 0) {
      reviewTableWrap.replaceChildren(
        el(
          'div',
          'empty-state',
          state.rawInput.trim()
            ? 'No secrets detected with the active categories. Add a custom secret above if needed.'
            : 'Paste text above or load an example to review detected secrets.',
        ),
      );
      return;
    }

    // Count occurrences per identical raw value so we can offer "Exclude all ×N"
    const valueCounts = new Map<string, string[]>();
    for (const m of result.matches) {
      const list = valueCounts.get(m.value) ?? [];
      list.push(m.id);
      valueCounts.set(m.value, list);
    }

    const table = el('table', 'review-table');
    const thead = el('thead');
    const headRow = el('tr');
    for (const label of ['Mask', 'Placeholder', 'Rule', 'Line:Col', 'Preview', 'Actions']) {
      headRow.appendChild(el('th', undefined, label));
    }
    thead.appendChild(headRow);

    const tbody = el('tbody');
    for (const match of result.matches) {
      const isExcluded = state.excludedMatchIds.has(match.id);
      const isRevealed = state.revealedMatchIds.has(match.id);
      const tr = el('tr', isExcluded ? 'review-row--excluded' : undefined);

      // Checkbox
      const tdCheck = el('td');
      const cb = el('input', 'inline-check');
      cb.type = 'checkbox';
      cb.checked = !isExcluded;
      cb.setAttribute('aria-label', `Mask ${match.ruleName} at line ${match.line}`);
      cb.addEventListener('change', () => {
        if (cb.checked) {
          state.excludedMatchIds.delete(match.id);
        } else {
          state.excludedMatchIds.add(match.id);
        }
        renderAll();
      });
      tdCheck.appendChild(cb);

      // Placeholder chip
      const tdPlaceholder = el('td', 'mono-cell');
      const assigned =
        result.placeholderByMatchId.get(match.id) ??
        activeVault.getPlaceholder(match.value) ??
        `[REDACTED_${match.placeholderPrefix}_?]`;
      if (isExcluded) {
        tdPlaceholder.appendChild(el('span', 'meta-pill', 'Skipped'));
      } else {
        tdPlaceholder.appendChild(el('mark', 'token-chip token-chip--redacted', assigned));
      }

      // Rule + optional entropy badge
      const tdRule = el('td');
      tdRule.appendChild(el('span', undefined, match.ruleName));
      if (match.entropy !== undefined) {
        tdRule.appendChild(document.createTextNode(' '));
        tdRule.appendChild(
          el('span', 'meta-pill meta-pill--entropy', `H=${match.entropy}`),
        );
      }

      // Line:Col
      const tdPos = el('td', 'mono-cell', `L${match.line}:${match.column}`);

      // Masked preview + Peek button
      const tdPrev = el('td');
      const prevWrap = el('div', 'preview-cell');
      const prevText = el(
        'span',
        'preview-value',
        isRevealed ? match.value : maskSecretPreview(match.value),
      );
      prevText.title = isRevealed ? match.value : 'Masked preview (click eye to reveal)';
      const eyeBtn = el('button', 'icon-btn-inline');
      eyeBtn.type = 'button';
      eyeBtn.title = isRevealed ? 'Hide value' : 'Peek value';
      eyeBtn.setAttribute('aria-label', isRevealed ? 'Hide value' : 'Peek value');
      setIcon(eyeBtn, isRevealed ? ICONS.eyeOff : ICONS.eye);
      eyeBtn.addEventListener('click', () => {
        if (state.revealedMatchIds.has(match.id)) {
          state.revealedMatchIds.delete(match.id);
        } else {
          state.revealedMatchIds.add(match.id);
        }
        renderReviewTable(result);
      });
      prevWrap.append(prevText, eyeBtn);
      tdPrev.appendChild(prevWrap);

      // Quick actions
      const tdAct = el('td');
      const sameIds = valueCounts.get(match.value) ?? [];
      if (sameIds.length > 1) {
        const allSameExcluded = sameIds.every((id) => state.excludedMatchIds.has(id));
        const bulkBtn = el(
          'button',
          'btn btn-sm',
          allSameExcluded ? `Include all ×${sameIds.length}` : `Exclude all ×${sameIds.length}`,
        );
        bulkBtn.type = 'button';
        bulkBtn.addEventListener('click', () => {
          for (const id of sameIds) {
            if (allSameExcluded) {
              state.excludedMatchIds.delete(id);
            } else {
              state.excludedMatchIds.add(id);
            }
          }
          renderAll();
        });
        tdAct.appendChild(bulkBtn);
      } else {
        tdAct.appendChild(el('span', 'meta-pill', match.confidence));
      }

      tr.append(tdCheck, tdPlaceholder, tdRule, tdPos, tdPrev, tdAct);
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    reviewTableWrap.replaceChildren(table);
  }

  function renderVault(): void {
    const entries = activeVault.entries();
    vaultToggleBtn.textContent = state.vaultExpanded
      ? `Hide Vault (${entries.length})`
      : `Show Vault (${entries.length})`;

    if (!state.vaultExpanded) {
      vaultBody.classList.add('hidden');
      return;
    }
    vaultBody.classList.remove('hidden');

    if (entries.length === 0) {
      vaultBody.replaceChildren(
        el(
          'div',
          'empty-state',
          'Session vault is empty. Redact text in Tab 1 to populate temporary placeholder mappings.',
        ),
      );
      return;
    }

    const table = el('table', 'review-table');
    const thead = el('thead');
    const hrow = el('tr');
    for (const label of ['Placeholder', 'Rule', 'Value (RAM Only)', 'Remove']) {
      hrow.appendChild(el('th', undefined, label));
    }
    thead.appendChild(hrow);

    const tbody = el('tbody');
    for (const entry of entries) {
      const revealed = state.revealedVaultPlaceholders.has(entry.placeholder);
      const tr = el('tr');

      const tdPh = el('td', 'mono-cell');
      tdPh.appendChild(el('mark', 'token-chip token-chip--redacted', entry.placeholder));

      const tdRule = el('td', undefined, entry.ruleName);

      const tdVal = el('td');
      const wrap = el('div', 'preview-cell');
      const valSpan = el(
        'span',
        'preview-value',
        revealed ? entry.value : maskSecretPreview(entry.value),
      );
      const eyeBtn = el('button', 'icon-btn-inline');
      eyeBtn.type = 'button';
      eyeBtn.title = revealed ? 'Hide value' : 'Peek value';
      setIcon(eyeBtn, revealed ? ICONS.eyeOff : ICONS.eye);
      eyeBtn.addEventListener('click', () => {
        if (state.revealedVaultPlaceholders.has(entry.placeholder)) {
          state.revealedVaultPlaceholders.delete(entry.placeholder);
        } else {
          state.revealedVaultPlaceholders.add(entry.placeholder);
        }
        renderVault();
      });
      wrap.append(valSpan, eyeBtn);
      tdVal.appendChild(wrap);

      const tdRm = el('td');
      const rmBtn = el('button', 'btn btn-sm');
      rmBtn.type = 'button';
      rmBtn.textContent = 'Forget';
      rmBtn.addEventListener('click', () => {
        pinnedVault.removePlaceholder(entry.placeholder);
        activeVault.removePlaceholder(entry.placeholder);
        state.revealedVaultPlaceholders.delete(entry.placeholder);
        // Exclude matching spans in current Raw Input so re-render does not immediately re-add it.
        for (const m of state.lastMatches) {
          if (m.value === entry.value) {
            state.excludedMatchIds.add(m.id);
          }
        }
        renderAll();
      });
      tdRm.appendChild(rmBtn);

      tr.append(tdPh, tdRule, tdVal, tdRm);
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    vaultBody.replaceChildren(table);
  }

  function renderAll(): void {
    // Update active tab visibility
    const isRedact = state.activeTab === 'redact';
    redactView.classList.toggle('hidden', !isRedact);
    restoreView.classList.toggle('hidden', isRedact);
    redactTabBtn.classList.toggle('tab-btn--active', isRedact);
    restoreTabBtn.classList.toggle('tab-btn--active', !isRedact);
    redactTabBtn.setAttribute('aria-selected', String(isRedact));
    restoreTabBtn.setAttribute('aria-selected', String(!isRedact));

    // Category chip states
    for (const [id, btn] of chipButtons.entries()) {
      btn.classList.toggle('chip--active', Boolean(state.enabledCategories[id]));
    }
    customRulesCount.textContent = String(state.customRules.filter((r) => r.enabled).length);

    // Run redaction pipeline
    const matches = detectSecrets(state.rawInput, {
      enabledCategories: state.enabledCategories,
      customValues: state.customValues,
      customRules: state.customRules,
    });
    state.lastMatches = matches;

    // Prune stale excluded IDs
    const currentIds = new Set(matches.map((m) => m.id));
    for (const id of state.excludedMatchIds) {
      if (!currentIds.has(id)) state.excludedMatchIds.delete(id);
    }

    // Evaluate current input on a clone of pinnedVault so typing never leaves stale entries.
    activeVault = pinnedVault.clone();
    const redactResult = redactText(state.rawInput, matches, state.excludedMatchIds, activeVault);
    state.lastRedactResult = redactResult;

    rawStats.textContent = `${countLines(state.rawInput)} lines · ${state.rawInput.length} chars`;
    redactedStats.textContent = `${redactResult.maskedOccurrenceCount} masked · ${redactResult.uniqueSecretCount} unique`;
    redactTabBadge.textContent = String(redactResult.maskedOccurrenceCount);
    toggleRedactHighlightBtn.textContent = state.redactHighlight ? 'Plain Text' : 'Highlight';
    copyRedactedBtn.disabled = redactResult.redactedText.length === 0;

    if (!state.rawInput) {
      redactedPreview.replaceChildren(
        el('span', 'preview-empty', 'Redacted output will appear here automatically…'),
      );
    } else {
      renderRedactedSegments(redactedPreview, redactResult.segments, state.redactHighlight);
    }

    renderCustomChips();
    renderReviewTable(redactResult);

    // Run restore pipeline
    const restoreResult = restoreText(state.restoreInput, activeVault);
    state.lastRestoreResult = restoreResult;

    restoreInStats.textContent = `${countLines(state.restoreInput)} lines · ${state.restoreInput.length} chars`;
    restoreOutStats.textContent = `${restoreResult.restoredCount} restored · ${restoreResult.unknownPlaceholders.length} unknown`;
    restoreTabBadge.textContent = String(restoreResult.restoredCount);
    toggleRestoreHighlightBtn.textContent = state.restoreHighlight ? 'Plain Text' : 'Highlight';
    copyRestoredBtn.disabled = restoreResult.restoredText.length === 0;

    if (restoreResult.unknownPlaceholders.length > 0) {
      unknownBanner.classList.remove('hidden');
      unknownText.replaceChildren(
        el('strong', undefined, 'Unknown placeholder(s): '),
        document.createTextNode(
          `${restoreResult.unknownPlaceholders.join(', ')} — not found in the current session vault (page may have refreshed or placeholder was altered by AI).`,
        ),
      );
    } else {
      unknownBanner.classList.add('hidden');
    }

    if (!state.restoreInput) {
      restorePreview.replaceChildren(
        el('span', 'preview-empty', 'Restored output will appear here automatically…'),
      );
    } else {
      renderRestoreSegments(restorePreview, restoreResult.segments, state.restoreHighlight);
    }

    renderVault();

    // Global vault badge
    clearSessionCount.textContent = String(activeVault.size);
    updateProofBadge();
  }

  // ── Security Proof Modal ─────────────────────────────────────────────────
  function openSecurityModal(): void {
    const backdrop = el('div', 'modal-backdrop');
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.setAttribute('aria-label', 'Security & Zero-Network Proof');

    const card = el('div', 'modal-card');
    const modalHeader = el('div', 'modal-header');
    const title = el('h2', 'modal-title');
    const titleIcon = el('span');
    setIcon(titleIcon, ICONS.shieldCheck);
    title.append(titleIcon, el('span', undefined, 'Zero-Network Security Proof'));
    const closeBtn = el('button', 'btn btn-icon');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Close modal');
    setIcon(closeBtn, ICONS.close);

    const closeModal = (): void => {
      backdrop.remove();
      window.removeEventListener('keydown', onKey);
    };
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === 'Escape') closeModal();
    };
    closeBtn.addEventListener('click', closeModal);
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal();
    });
    window.addEventListener('keydown', onKey);
    modalHeader.append(title, closeBtn);

    const body = el('div', 'modal-body');
    const csp = getActiveCspContent();
    const storage = getStorageAudit();
    const res = countExternalResources();

    const grid = el('div', 'audit-grid');
    const mkAuditCard = (label: string, value: string, warn = false): HTMLElement => {
      const c = el('div', 'audit-card');
      c.append(
        el('div', 'audit-label', label),
        el('div', warn ? 'audit-value audit-value--warn' : 'audit-value', value),
      );
      return c;
    };

    grid.append(
      mkAuditCard('External Requests', `${res.external} of ${res.total}`, res.external > 0),
      mkAuditCard(
        'CSP connect-src',
        csp ? (csp.includes("connect-src 'none'") ? "'none' (Enforced)" : 'Custom') : 'Dev server (prod only)',
        !csp,
      ),
      mkAuditCard(
        'localStorage / sessionStorage',
        `${storage.localKeys} / ${storage.sessionKeys} keys`,
        storage.localKeys > 0 || storage.sessionKeys > 0,
      ),
      mkAuditCard(
        'Cookies / Vault',
        `${storage.cookiesPresent ? 'Present' : '0 cookies'} · ${activeVault.size} in RAM`,
        storage.cookiesPresent,
      ),
    );

    const cspSection = el('div');
    cspSection.appendChild(el('div', 'audit-label', 'Active Content-Security-Policy'));
    const cspBox = el(
      'pre',
      'code-box mt-xs',
      csp ??
        "No <meta> CSP tag active in `vite dev` (HMR requires WebSockets). Run `npm run build && npm run preview` to inspect the strict production CSP with connect-src 'none'.",
    );
    cspSection.appendChild(cspBox);

    const testRow = el('div', 'stack-sm');

    const testBtn = el('button', 'btn btn-sm self-start');
    testBtn.type = 'button';
    testBtn.textContent = 'Test CSP Block (attempt fetch to example.com)';

    const testOutput = el('pre', 'code-box hidden');
    testBtn.addEventListener('click', async () => {
      testOutput.classList.remove('hidden');
      testOutput.textContent = 'Attempting fetch("https://example.com")…';
      try {
        await fetch('https://example.com', { mode: 'no-cors' });
        testOutput.textContent =
          'Request was NOT blocked by CSP. (Expected when running `vite dev`; test on the built production page to see strict CSP blocking.)';
      } catch (err) {
        testOutput.textContent = `BLOCKED by browser policy:\n${err instanceof Error ? err.message : String(err)}`;
      }
      updateProofBadge();
    });
    testRow.append(testBtn, testOutput);

    body.append(grid, cspSection, testRow);
    card.append(modalHeader, body);
    backdrop.appendChild(card);
    document.body.appendChild(backdrop);
  }

  // ── Custom Regex Rules Modal ─────────────────────────────────────────────
  function openRulesModal(): void {
    const backdrop = el('div', 'modal-backdrop');
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.setAttribute('aria-label', 'Custom Regex Rules');

    const card = el('div', 'modal-card');
    const modalHeader = el('div', 'modal-header');
    const title = el('h2', 'modal-title');
    const titleIcon = el('span');
    setIcon(titleIcon, ICONS.sliders);
    title.append(titleIcon, el('span', undefined, 'Custom Regex Rules (In-Memory)'));
    const closeBtn = el('button', 'btn btn-icon');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Close modal');
    setIcon(closeBtn, ICONS.close);

    const closeModal = (): void => {
      backdrop.remove();
      window.removeEventListener('keydown', onKey);
    };
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === 'Escape') closeModal();
    };
    closeBtn.addEventListener('click', closeModal);
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal();
    });
    window.addEventListener('keydown', onKey);
    modalHeader.append(title, closeBtn);

    const body = el('div', 'modal-body');

    const form = el('form', 'rule-form-grid');
    const nameInput = el('input', 'text-input');
    nameInput.placeholder = 'e.g. Internal Customer ID';
    const prefixInput = el('input', 'text-input');
    prefixInput.placeholder = 'e.g. CUSTOMER_ID';
    const patternInput = el('input', 'text-input');
    patternInput.placeholder = 'e.g. CUST-[0-9]{8}';
    const errorEl = el('div', 'error-text full-span hidden');

    const mkField = (label: string, input: HTMLInputElement, full = false): HTMLElement => {
      const wrap = el('label', full ? 'field-label full-span' : 'field-label');
      wrap.append(el('span', undefined, label), input);
      return wrap;
    };

    const submitRow = el('div', 'full-span row-wrap');

    const addRuleBtn = el('button', 'btn btn-sm btn-primary');
    addRuleBtn.type = 'submit';
    addRuleBtn.textContent = 'Add Rule';

    const exportBtn = el('button', 'btn btn-sm');
    exportBtn.type = 'button';
    const dlIcon = el('span');
    setIcon(dlIcon, ICONS.download);
    exportBtn.append(dlIcon, el('span', undefined, 'Export JSON'));
    exportBtn.addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(state.customRules, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'maskpaste-rules.json';
      a.click();
      URL.revokeObjectURL(url);
      showToast('Exported custom rules JSON');
    });

    const importInput = el('input');
    importInput.type = 'file';
    importInput.accept = 'application/json,.json';
    importInput.className = 'hidden';

    const importBtn = el('button', 'btn btn-sm');
    importBtn.type = 'button';
    const ulIcon = el('span');
    setIcon(ulIcon, ICONS.upload);
    importBtn.append(ulIcon, el('span', undefined, 'Import JSON'));
    importBtn.addEventListener('click', () => importInput.click());

    importInput.addEventListener('change', async () => {
      const file = importInput.files?.[0];
      if (!file) return;
      try {
        const parsed = JSON.parse(await file.text());
        if (!Array.isArray(parsed)) throw new Error('Expected a JSON array of rules');
        let added = 0;
        for (const item of parsed) {
          if (item && typeof item.pattern === 'string') {
            new RegExp(item.pattern); // Validate syntax
            state.customRules.push({
              id: `imp_${Date.now()}_${added}`,
              name: typeof item.name === 'string' ? item.name : 'Imported Rule',
              pattern: item.pattern,
              flags: typeof item.flags === 'string' ? item.flags : '',
              placeholderPrefix:
                typeof item.placeholderPrefix === 'string' ? item.placeholderPrefix : 'CUSTOM',
              enabled: item.enabled !== false,
            });
            added++;
          }
        }
        errorEl.classList.add('hidden');
        renderRuleList();
        renderAll();
        showToast(`Imported ${added} custom rule(s)`);
      } catch (err) {
        errorEl.classList.remove('hidden');
        errorEl.textContent = `Import failed: ${err instanceof Error ? err.message : 'invalid JSON'}`;
      }
      importInput.value = '';
    });

    submitRow.append(addRuleBtn, exportBtn, importBtn, importInput);
    form.append(
      mkField('Rule Name', nameInput),
      mkField('Placeholder Prefix', prefixInput),
      mkField('Regex Pattern', patternInput, true),
      errorEl,
      submitRow,
    );

    const listWrap = el('div', 'stack-xs');

    function renderRuleList(): void {
      if (state.customRules.length === 0) {
        listWrap.replaceChildren(
          el('div', 'empty-state', 'No custom regex rules added yet.'),
        );
        return;
      }
      const rows = state.customRules.map((rule) => {
        const row = el('div', 'custom-rule-row');
        const info = el('div', 'custom-rule-info');
        info.append(
          el('strong', undefined, `${rule.name} ([REDACTED_${rule.placeholderPrefix.toUpperCase()}_N])`),
          el('span', 'custom-rule-pattern', `/${rule.pattern}/${rule.flags ?? ''}`),
        );
        const actions = el('div', 'pane-actions');
        const cb = el('input', 'inline-check');
        cb.type = 'checkbox';
        cb.checked = rule.enabled;
        cb.addEventListener('change', () => {
          rule.enabled = cb.checked;
          renderAll();
        });
        const del = el('button', 'btn btn-sm', 'Delete');
        del.type = 'button';
        del.addEventListener('click', () => {
          state.customRules = state.customRules.filter((r) => r.id !== rule.id);
          renderRuleList();
          renderAll();
        });
        actions.append(cb, del);
        row.append(info, actions);
        return row;
      });
      listWrap.replaceChildren(...rows);
    }

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const pattern = patternInput.value.trim();
      if (!pattern) {
        errorEl.classList.remove('hidden');
        errorEl.textContent = 'Please enter a regular expression pattern.';
        return;
      }
      try {
        new RegExp(pattern);
      } catch (err) {
        errorEl.classList.remove('hidden');
        errorEl.textContent = `Invalid regex: ${err instanceof Error ? err.message : String(err)}`;
        return;
      }
      errorEl.classList.add('hidden');
      state.customRules.push({
        id: `cr_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        name: nameInput.value.trim() || 'Custom Rule',
        placeholderPrefix: prefixInput.value.trim() || 'CUSTOM',
        pattern,
        enabled: true,
      });
      nameInput.value = '';
      prefixInput.value = '';
      patternInput.value = '';
      renderRuleList();
      renderAll();
      showToast('Custom rule added');
    });

    renderRuleList();
    body.append(form, listWrap);
    card.append(modalHeader, body);
    backdrop.appendChild(card);
    document.body.appendChild(backdrop);
  }

  // Keyboard shortcut: Ctrl+Shift+C / Cmd+Shift+C copies active output when nothing is selected
  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
      const selection = window.getSelection()?.toString() ?? '';
      if (selection.length > 0) return;
      if (document.querySelector('.modal-backdrop')) return;
      if (state.activeTab === 'redact' && state.lastRedactResult?.redactedText) {
        e.preventDefault();
        copyRedactedBtn.click();
      } else if (state.activeTab === 'restore' && state.lastRestoreResult?.restoredText) {
        e.preventDefault();
        copyRestoredBtn.click();
      }
    }
  });

  // Initial render
  renderAll();
}
