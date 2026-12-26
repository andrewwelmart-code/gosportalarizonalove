import { defineConfig } from 'vite';

// base: '/gosportalarizonalove/' — абсолютный путь для GitHub Pages проекта
// https://andrewwelmart-code.github.io/gosportalarizonalove/
// (надёжнее относительного './' при открытии вложенных URL и 404-страниц)
export default defineConfig({
  base: '/gosportalarizonalove/',
  build: {
    target: 'es2020',
    sourcemap: false
  }
});
