import type { RedactedSegment, RestoreSegment } from '../engine';

/**
 * Generates a safe masked preview string for human review rows without
 * immediately exposing the full credential on screen.
 */
export function maskSecretPreview(value: string): string {
  const singleLine = value.replace(/\r?\n/g, ' ↵ ');
  if (singleLine.startsWith('-----BEGIN ')) {
    const endIdx = singleLine.indexOf('-----', 11);
    const header = endIdx > 0 ? singleLine.slice(0, endIdx + 5) : singleLine.slice(0, 28);
    return `${header} ••• (${value.length} chars)`;
  }

  if (singleLine.length <= 6) {
    return '•'.repeat(Math.max(4, singleLine.length));
  }
  if (singleLine.length <= 14) {
    return `${singleLine.slice(0, 2)}••••${singleLine.slice(-2)}`;
  }
  return `${singleLine.slice(0, 4)}••••${singleLine.slice(-4)}`;
}

/**
 * Renders redacted segments strictly via textContent (100% XSS-safe).
 */
export function renderRedactedSegments(
  container: HTMLElement,
  segments: RedactedSegment[],
  highlight: boolean,
): void {
  const frag = document.createDocumentFragment();

  if (!highlight) {
    let combined = '';
    for (const seg of segments) combined += seg.text;
    frag.appendChild(document.createTextNode(combined));
    container.replaceChildren(frag);
    return;
  }

  for (const seg of segments) {
    if (seg.type === 'text') {
      frag.appendChild(document.createTextNode(seg.text));
    } else {
      const mark = document.createElement('mark');
      mark.className = 'token-chip token-chip--redacted';
      mark.title = seg.ruleName;
      mark.textContent = seg.text;
      frag.appendChild(mark);
    }
  }

  container.replaceChildren(frag);
}

/**
 * Renders restored segments strictly via textContent (100% XSS-safe).
 */
export function renderRestoreSegments(
  container: HTMLElement,
  segments: RestoreSegment[],
  highlight: boolean,
): void {
  const frag = document.createDocumentFragment();

  if (!highlight) {
    let combined = '';
    for (const seg of segments) combined += seg.text;
    frag.appendChild(document.createTextNode(combined));
    container.replaceChildren(frag);
    return;
  }

  for (const seg of segments) {
    if (seg.type === 'text') {
      frag.appendChild(document.createTextNode(seg.text));
    } else if (seg.type === 'restored') {
      const mark = document.createElement('mark');
      mark.className = 'token-chip token-chip--restored';
      mark.title = `Restored from ${seg.placeholder}`;
      mark.textContent = seg.text;
      frag.appendChild(mark);
    } else {
      const mark = document.createElement('mark');
      mark.className = 'token-chip token-chip--unknown';
      mark.title = 'Not found in current in-memory session vault';
      mark.textContent = seg.text;
      frag.appendChild(mark);
    }
  }

  container.replaceChildren(frag);
}
