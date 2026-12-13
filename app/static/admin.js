(() => {
  'use strict';

  function formatBytes(value) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let size = Number(value) || 0;
    let index = 0;
    while (size >= 1024 && index < units.length - 1) {
      size /= 1024;
      index += 1;
    }
    return index === 0 ? `${Math.round(size)} B` : `${size.toFixed(1)} ${units[index]}`;
  }

  const input = document.getElementById('file-input');
  const dropzone = document.getElementById('dropzone');
  const selection = document.getElementById('file-selection');
  const uploadButton = document.getElementById('upload-button');
  const uploadForm = document.getElementById('upload-form');

  function renderSelection() {
    if (!input || !selection) return;
    const files = Array.from(input.files || []);
    selection.replaceChildren();
    selection.hidden = files.length === 0;
    for (const file of files) {
      const chip = document.createElement('span');
      chip.className = 'selected-file';
      chip.textContent = `${file.name} · ${formatBytes(file.size)}`;
      chip.title = `${file.name} (${formatBytes(file.size)})`;
      selection.appendChild(chip);
    }
    if (uploadButton) {
      uploadButton.disabled = files.length === 0;
    }
  }

  if (input) {
    input.addEventListener('change', renderSelection);
  }

  if (dropzone && input) {
    const activate = (event) => {
      event.preventDefault();
      dropzone.classList.add('dragover');
    };
    const deactivate = (event) => {
      event.preventDefault();
      dropzone.classList.remove('dragover');
    };
    dropzone.addEventListener('dragenter', activate);
    dropzone.addEventListener('dragover', activate);
    dropzone.addEventListener('dragleave', deactivate);
    dropzone.addEventListener('drop', (event) => {
      deactivate(event);
      if (!event.dataTransfer || !event.dataTransfer.files.length) return;
      try {
        input.files = event.dataTransfer.files;
        renderSelection();
      } catch (error) {
        // Some browsers refuse programmatic file assignment; the file picker
        // remains available.
      }
    });
  }

  if (uploadForm && uploadButton) {
    uploadForm.addEventListener('submit', () => {
      uploadButton.disabled = true;
      uploadButton.textContent = 'Uploading…';
    });
  }

  const toggleBoxes = document.querySelectorAll('.toggle-form input[type="checkbox"]');
  toggleBoxes.forEach((checkbox) => {
    checkbox.addEventListener('change', () => {
      const form = checkbox.form;
      if (!form) return;
      if (typeof form.requestSubmit === 'function') {
        form.requestSubmit();
      } else {
        form.submit();
      }
    });
  });
  if (toggleBoxes.length) {
    document.body.classList.add('admin-js');
  }

  document.querySelectorAll('.delete-form').forEach((form) => {
    form.addEventListener('submit', (event) => {
      const message = form.dataset.confirm || 'Delete this file? This cannot be undone.';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
})();
