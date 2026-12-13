(() => {
  'use strict';

  const root = document.documentElement;
  const THEME_KEY = 'files-theme';
  const configured = root.dataset.defaultTheme || 'dark';

  let stored = null;
  try {
    stored = localStorage.getItem(THEME_KEY);
  } catch (error) {
    // Storage can be disabled; the server default still applies.
  }

  let theme = stored === 'light' || stored === 'dark' ? stored : null;
  if (!theme) {
    if (configured === 'light' || configured === 'dark') {
      theme = configured;
    } else if (configured === 'system') {
      theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    } else {
      theme = 'dark';
    }
  }
  root.dataset.theme = theme;

  function updateThemeColor() {
    const meta = document.getElementById('theme-color');
    if (meta) {
      meta.setAttribute('content', root.dataset.theme === 'light' ? '#f4f7fc' : '#070b14');
    }
  }

  function updateThemeButton(button) {
    const isDark = root.dataset.theme === 'dark';
    const label = isDark ? 'Switch to light theme' : 'Switch to dark theme';
    button.setAttribute('aria-label', label);
    button.title = label;
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.body.classList.add('js');
    updateThemeColor();

    const themeButton = document.getElementById('theme-toggle');
    if (themeButton) {
      updateThemeButton(themeButton);
      themeButton.addEventListener('click', () => {
        root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
        try {
          localStorage.setItem(THEME_KEY, root.dataset.theme);
        } catch (error) {
          // The theme still changes for this page load.
        }
        updateThemeColor();
        updateThemeButton(themeButton);
      });
    }
  });
})();
