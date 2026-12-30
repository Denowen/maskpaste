import { defineConfig, type Plugin } from 'vitest/config';

const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'self'",
  "object-src 'none'",
].join('; ') + ';';

function injectStrictCspPlugin(): Plugin {
  return {
    name: 'inject-strict-csp',
    apply: 'build',
    transformIndexHtml(html) {
      const metaTag = `  <meta http-equiv="Content-Security-Policy" content="${STRICT_CSP}">\n`;
      return html.replace('<!-- CSP_PLACEHOLDER -->', metaTag);
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [injectStrictCspPlugin()],
  build: {
    outDir: 'dist',
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
