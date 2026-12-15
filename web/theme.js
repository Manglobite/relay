'use strict';

// Runs before first paint: applying a stored choice later would flash the wrong theme.
(() => {
  const root = document.documentElement;
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const labels = { system: 'Тема: как в системе', light: 'Тема: светлая', dark: 'Тема: тёмная' };
  const apply = () => {
    const stored = localStorage.getItem('theme');
    const choice = stored === 'light' || stored === 'dark' ? stored : 'system';
    root.dataset.theme = choice === 'system' ? (media.matches ? 'dark' : 'light') : choice;
    root.dataset.themeChoice = choice;
    // The script runs in <head>, before the button exists; the first paint only needs the dataset.
    const button = document.getElementById('theme-toggle');
    if (button) {
      button.title = labels[choice];
      button.setAttribute('aria-label', `${labels[choice]}. Нажмите, чтобы переключить`);
    }
  };
  apply();
  media.addEventListener('change', apply);
  document.addEventListener('DOMContentLoaded', apply);
  window.relayTheme = {
    cycle() {
      const next = { system: 'light', light: 'dark', dark: 'system' }[root.dataset.themeChoice];
      if (next === 'system') localStorage.removeItem('theme');
      else localStorage.setItem('theme', next);
      apply();
    },
  };
})();
