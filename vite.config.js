import { defineConfig } from 'vite';

// base: './' — сборка работает и в корне домена, и в подпапке
// (например, GitHub Pages: https://<user>.github.io/gosportalarizonalove/)
export default defineConfig({
  base: './',
  build: {
    target: 'es2020',
    sourcemap: false
  }
});
