(() => {
  'use strict';

  const input = document.getElementById('file-search');
  const list = document.getElementById('file-list');
  const folderSection = document.querySelector('.folder-section');
  const folderCards = folderSection ? Array.from(folderSection.querySelectorAll('.folder-card')) : [];
  const fileRows = list ? Array.from(list.querySelectorAll('.file-row')) : [];
  const count = document.getElementById('filter-count');
  const noMatches = document.getElementById('no-matches');
  const fileSection = document.querySelector('.file-section');

  if (input && (fileRows.length || folderCards.length)) {
    const applyFilter = () => {
      const needle = input.value.trim().toLocaleLowerCase();
      let visibleFiles = 0;
      let visibleFolders = 0;

      for (const row of fileRows) {
        const name = (row.dataset.name || '').toLocaleLowerCase();
        const match = !needle || name.includes(needle);
        row.hidden = !match;
        if (match) visibleFiles += 1;
      }
      for (const card of folderCards) {
        const name = (card.dataset.name || '').toLocaleLowerCase();
        const match = !needle || name.includes(needle);
        card.hidden = !match;
        if (match) visibleFolders += 1;
      }

      if (fileSection) fileSection.hidden = visibleFiles === 0;
      if (folderSection) folderSection.hidden = visibleFolders === 0;
      if (count) count.textContent = `${visibleFiles + visibleFolders} shown`;
      if (noMatches) noMatches.hidden = visibleFiles + visibleFolders !== 0;
    };
    input.addEventListener('input', applyFilter);
  }

  async function copyText(value) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
      return;
    }
    const helper = document.createElement('textarea');
    helper.value = value;
    helper.className = 'copy-helper';
    helper.setAttribute('readonly', '');
    document.body.appendChild(helper);
    helper.select();
    try {
      document.execCommand('copy');
    } finally {
      helper.remove();
    }
  }

  document.querySelectorAll('.copy-btn').forEach((button) => {
    button.addEventListener('click', async () => {
      const label = button.querySelector('span');
      const original = label ? label.textContent : '';
      const url = new URL(button.dataset.link, window.location.href).href;
      try {
        await copyText(url);
        if (label) label.textContent = 'Copied';
      } catch (error) {
        if (label) label.textContent = 'Copy failed';
      }
      window.setTimeout(() => {
        if (label) label.textContent = original;
      }, 1600);
    });
  });
})();
