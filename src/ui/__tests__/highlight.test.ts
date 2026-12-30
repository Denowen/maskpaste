import { afterEach, describe, expect, it } from 'vitest';
import {
  maskSecretPreview,
  renderRedactedSegments,
  renderRestoreSegments,
} from '../highlight';

interface MockNode {
  kind: 'text' | 'element' | 'fragment';
  tagName?: string;
  className?: string;
  title?: string;
  textContent: string;
  children: MockNode[];
  appendChild(child: MockNode): MockNode;
  replaceChildren(...nodes: MockNode[]): void;
}

function createMockNode(kind: MockNode['kind'], tagName?: string, text = ''): MockNode {
  const node: MockNode = {
    kind,
    tagName,
    textContent: text,
    children: [],
    appendChild(child: MockNode) {
      this.children.push(child);
      return child;
    },
    replaceChildren(...nodes: MockNode[]) {
      this.children = [];
      for (const n of nodes) {
        if (n.kind === 'fragment') {
          this.children.push(...n.children);
        } else {
          this.children.push(n);
        }
      }
    },
  };
  return node;
}

const originalDocument = globalThis.document;

afterEach(() => {
  if (originalDocument === undefined) {
    // @ts-expect-error cleanup test mock
    delete globalThis.document;
  } else {
    globalThis.document = originalDocument;
  }
});

describe('maskSecretPreview', () => {
  it('masks short secrets completely', () => {
    expect(maskSecretPreview('abc')).toBe('••••');
    expect(maskSecretPreview('123456')).toBe('••••••');
  });

  it('shows brief edge hints for medium and long secrets', () => {
    expect(maskSecretPreview('secret1234')).toBe('se••••34');
    expect(maskSecretPreview('very_long_api_key_value_9988')).toBe('very••••9988');
  });

  it('collapses PEM private keys into a single safe line', () => {
    const pem = [
      ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '),
      'MIIEowIBAAKCAQEA000000',
      ['-----END', 'RSA PRIVATE KEY-----'].join(' '),
    ].join('\n');
    const preview = maskSecretPreview(pem);
    expect(preview).toContain('RSA PRIVATE KEY-----');
    expect(preview).toContain('•••');
    expect(preview).not.toContain('MIIEowIBAAKCAQEA');
  });
});

describe('XSS-safe segment rendering', () => {
  function installMockDocument() {
    globalThis.document = {
      createDocumentFragment: () => createMockNode('fragment'),
      createTextNode: (text: string) => createMockNode('text', undefined, text),
      createElement: (tag: string) => createMockNode('element', tag),
    } as unknown as Document;
  }

  it('renders HTML/script payloads strictly as text nodes in redacted output', () => {
    installMockDocument();
    const container = createMockNode('element', 'pre');
    const xssPayload = '<script>alert("xss")</script><img src=x onerror=alert(1)>';

    renderRedactedSegments(
      container as unknown as HTMLElement,
      [
        { type: 'text', text: xssPayload },
        {
          type: 'placeholder',
          text: '[REDACTED_CUSTOM_1]',
          matchId: '1',
          category: 'custom',
          ruleName: xssPayload,
        },
      ],
      true,
    );

    expect(container.children).toHaveLength(2);
    expect(container.children[0].kind).toBe('text');
    expect(container.children[0].textContent).toBe(xssPayload);
    expect(container.children[1].kind).toBe('element');
    expect(container.children[1].tagName).toBe('mark');
    expect(container.children[1].textContent).toBe('[REDACTED_CUSTOM_1]');
  });

  it('renders HTML/script payloads strictly as text nodes in restored output', () => {
    installMockDocument();
    const container = createMockNode('element', 'pre');
    const xssPayload = '<svg onload=alert(1)>';

    renderRestoreSegments(
      container as unknown as HTMLElement,
      [
        { type: 'text', text: 'prefix ' },
        { type: 'restored', text: xssPayload, placeholder: '[REDACTED_CUSTOM_1]' },
        { type: 'unknown', text: '[REDACTED_UNKNOWN_9]' },
      ],
      true,
    );

    expect(container.children).toHaveLength(3);
    expect(container.children[1].kind).toBe('element');
    expect(container.children[1].tagName).toBe('mark');
    expect(container.children[1].textContent).toBe(xssPayload);
    expect(container.children[2].className).toBe('token-chip token-chip--unknown');
  });

  it('flattens segments into a single plain text node when highlighting is off', () => {
    installMockDocument();
    const container = createMockNode('element', 'pre');

    renderRedactedSegments(
      container as unknown as HTMLElement,
      [
        { type: 'text', text: 'key=' },
        {
          type: 'placeholder',
          text: '[REDACTED_ENV_SECRET_1]',
          matchId: '1',
          category: 'env_secret',
          ruleName: '.env Secret',
        },
      ],
      false,
    );

    expect(container.children).toHaveLength(1);
    expect(container.children[0].kind).toBe('text');
    expect(container.children[0].textContent).toBe('key=[REDACTED_ENV_SECRET_1]');
  });
});
