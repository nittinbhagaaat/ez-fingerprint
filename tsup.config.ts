import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: { client: 'src/client.ts' },
    format: ['esm', 'cjs'],
    platform: 'browser',
    dts: true,
    sourcemap: true,
    clean: false,
    splitting: false,
    treeshake: true,
    // Bundle @simplewebauthn/browser so client.js works directly in <script type="module">
    // as well as in Vite, Webpack, Next.js, and other bundlers.
    noExternal: ['@simplewebauthn/browser'],
    outExtension({ format }) {
      return {
        js: format === 'cjs' ? '.cjs' : '.js',
      };
    },
  },
  {
    entry: { server: 'src/server.ts' },
    format: ['esm', 'cjs'],
    platform: 'node',
    dts: true,
    sourcemap: true,
    clean: false,
    splitting: false,
    treeshake: true,
    external: ['express', '@simplewebauthn/server'],
    outExtension({ format }) {
      return {
        js: format === 'cjs' ? '.cjs' : '.js',
      };
    },
  },
]);
