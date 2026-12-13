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

  const fileInput = document.getElementById('file-input');
  const folderInput = document.getElementById('folder-input');
  const dropzone = document.getElementById('dropzone');
  const selection = document.getElementById('file-selection');
  const uploadButton = document.getElementById('upload-button');
  const uploadForm = document.getElementById('upload-form');

  function selectedUploadFiles() {
    const files = [];
    for (const input of [fileInput, folderInput]) {
      if (input && input.files) {
        files.push(...Array.from(input.files));
      }
    }
    return files;
  }

  function renderSelection() {
    const files = selectedUploadFiles();
    if (selection) {
      selection.replaceChildren();
      selection.hidden = files.length === 0;
      for (const file of files) {
        const label = file.webkitRelativePath || file.name;
        const chip = document.createElement('span');
        chip.className = 'selected-file';
        chip.textContent = `${label} · ${formatBytes(file.size)}`;
        chip.title = `${label} (${formatBytes(file.size)})`;
        selection.appendChild(chip);
      }
    }
    if (uploadButton) {
      uploadButton.disabled = files.length === 0;
    }
  }

  for (const input of [fileInput, folderInput]) {
    if (input) input.addEventListener('change', renderSelection);
  }

  if (dropzone && fileInput) {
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
        fileInput.files = event.dataTransfer.files;
        renderSelection();
      } catch (error) {
        // Some browsers refuse programmatic file assignment; the picker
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

  const bulkForm = document.getElementById('bulk-move-form');
  const fileChecks = Array.from(document.querySelectorAll('.file-select'));
  const selectAll = document.getElementById('select-all-files');
  const selectionCount = document.getElementById('selection-count');

  function updateSelectionCount() {
    const count = fileChecks.filter((checkbox) => checkbox.checked).length;
    if (selectionCount) selectionCount.textContent = `${count} selected`;
    if (selectAll) {
      selectAll.checked = count > 0 && count === fileChecks.length;
      selectAll.indeterminate = count > 0 && count < fileChecks.length;
    }
  }

  if (selectAll) {
    selectAll.addEventListener('change', () => {
      for (const checkbox of fileChecks) checkbox.checked = selectAll.checked;
      updateSelectionCount();
    });
  }
  for (const checkbox of fileChecks) {
    checkbox.addEventListener('change', updateSelectionCount);
  }
  if (bulkForm) {
    bulkForm.addEventListener('submit', (event) => {
      if (!fileChecks.some((checkbox) => checkbox.checked)) {
        event.preventDefault();
        window.alert('Select at least one file to move.');
      }
    });
    updateSelectionCount();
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
