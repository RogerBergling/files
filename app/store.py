"""Filesystem-backed metadata index and object store.

Layout::

    /data/index.json        metadata, atomically replaced
    /data/files/<id>        file bytes, random id as the name
    /data/tmp/              in-progress uploads

The index is a small versioned tree of folders and files. Folder ids and file
ids are random; folder names are display metadata only and never become paths.

The public application reads this directory but never writes it. The admin
application is the only writer.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shutil
import stat
import tempfile
import threading
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # Linux is the deployment target; tests may run on other platforms.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger("files.store")

INDEX_VERSION = 2
INDEX_NAME = "index.json"
FILES_DIR_NAME = "files"
TMP_DIR_NAME = "tmp"
LOCK_NAME = ".index.lock"
MAX_NOTE_LENGTH = 500
MAX_FOLDER_NAME_LENGTH = 80
MAX_FOLDER_DEPTH = 16

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_NOTE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class StoreError(RuntimeError):
    """The store is missing, unreadable, or corrupt."""


class NotFound(StoreError):
    """No such file or folder record."""


class FolderNotEmpty(StoreError):
    """A folder still contains files or child folders."""


class InvalidName(StoreError):
    """A folder name or note is invalid."""


class FileTooLarge(StoreError):
    """The upload exceeded the configured byte budget."""


class ReadOnlyStore(StoreError):
    """A write was attempted on a read-only store."""


@dataclass(frozen=True)
class FolderRecord:
    id: str
    name: str
    parent_id: str | None
    created_at: str
    protected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "parent_id": self.parent_id,
            "created_at": self.created_at,
            "protected": self.protected,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> FolderRecord:
        if not isinstance(raw, dict):
            raise StoreError("index folder is not an object")
        folder_id = raw.get("id")
        name = raw.get("name")
        parent_id = raw.get("parent_id")
        created_at = raw.get("created_at")
        protected = raw.get("protected", False)
        if not isinstance(folder_id, str) or not _ID_RE.fullmatch(folder_id):
            raise StoreError("index contains an invalid folder id")
        if (
            not isinstance(name, str)
            or not name
            or len(name) > MAX_FOLDER_NAME_LENGTH
            or "/" in name
            or "\\" in name
            or _CONTROL_RE.search(name)
            or _BIDI_RE.search(name)
        ):
            raise StoreError(f"index contains an invalid folder name for {folder_id}")
        if parent_id is not None and (
            not isinstance(parent_id, str) or not _ID_RE.fullmatch(parent_id)
        ):
            raise StoreError(f"index contains an invalid parent for {folder_id}")
        if not isinstance(created_at, str):
            raise StoreError(f"index contains an invalid timestamp for {folder_id}")
        if not isinstance(protected, bool):
            raise StoreError(f"index contains an invalid protection flag for {folder_id}")
        try:
            datetime.fromisoformat(created_at)
        except ValueError as exc:
            raise StoreError(f"index contains an invalid timestamp for {folder_id}") from exc
        return cls(
            id=folder_id,
            name=name,
            parent_id=parent_id,
            created_at=created_at,
            protected=protected,
        )


@dataclass(frozen=True)
class FileRecord:
    id: str
    name: str
    size: int
    sha256: str
    created_at: str
    enabled: bool = True
    folder_id: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "created_at": self.created_at,
            "enabled": self.enabled,
            "folder_id": self.folder_id,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> FileRecord:
        if not isinstance(raw, dict):
            raise StoreError("index record is not an object")
        file_id = raw.get("id")
        name = raw.get("name")
        size = raw.get("size")
        digest = raw.get("sha256")
        created_at = raw.get("created_at")
        enabled = raw.get("enabled", True)
        folder_id = raw.get("folder_id")
        note = raw.get("note", "")
        if not isinstance(file_id, str) or not _ID_RE.fullmatch(file_id):
            raise StoreError("index contains an invalid file id")
        if not isinstance(name, str) or not name or len(name) > 255:
            raise StoreError(f"index contains an invalid filename for {file_id}")
        if _CONTROL_RE.search(name) or _BIDI_RE.search(name):
            raise StoreError(f"index contains an unsafe filename for {file_id}")
        if not isinstance(size, int) or size < 0:
            raise StoreError(f"index contains an invalid size for {file_id}")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise StoreError(f"index contains an invalid checksum for {file_id}")
        if not isinstance(created_at, str):
            raise StoreError(f"index contains an invalid timestamp for {file_id}")
        try:
            datetime.fromisoformat(created_at)
        except ValueError as exc:
            raise StoreError(f"index contains an invalid timestamp for {file_id}") from exc
        if not isinstance(enabled, bool):
            raise StoreError(f"index contains an invalid visibility flag for {file_id}")
        if folder_id is not None and (
            not isinstance(folder_id, str) or not _ID_RE.fullmatch(folder_id)
        ):
            raise StoreError(f"index contains an invalid folder for {file_id}")
        if not isinstance(note, str) or len(note) > MAX_NOTE_LENGTH:
            raise StoreError(f"index contains an invalid note for {file_id}")
        if _NOTE_CONTROL_RE.search(note) or _BIDI_RE.search(note):
            raise StoreError(f"index contains an unsafe note for {file_id}")
        return cls(
            id=file_id,
            name=name,
            size=size,
            sha256=digest,
            created_at=created_at,
            enabled=enabled,
            folder_id=folder_id,
            note=note,
        )


@dataclass(frozen=True)
class IndexSnapshot:
    folders: tuple[FolderRecord, ...] = ()
    files: tuple[FileRecord, ...] = ()


@dataclass(frozen=True)
class FolderSummary:
    folder: FolderRecord
    depth: int
    path: str
    file_count: int
    total_bytes: int
    child_count: int
    protected: bool = False


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def new_id() -> str:
    """Return a 128-bit random, URL-safe object/folder id."""
    return secrets.token_urlsafe(16)


def is_valid_id(value: str) -> bool:
    return bool(_ID_RE.fullmatch(value or ""))


def sanitize_filename(value: str | None) -> str:
    """Return a safe display filename.

    The name is only ever used for display and the Content-Disposition header;
    object paths are random ids. This still removes path components, control
    characters, bidi overrides and unreasonable lengths so a crafted upload
    cannot spoof its extension or break an HTTP header.
    """
    name = (value or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = unicodedata.normalize("NFC", name)
    name = _CONTROL_RE.sub("", name)
    name = _BIDI_RE.sub("", name)
    name = name.strip().strip("\r\n\t ")
    if name in {"", ".", ".."}:
        name = "file"
    if len(name) > 180:
        stem, dot, suffix = name.rpartition(".")
        if dot and 0 < len(suffix) <= 20:
            keep = 180 - len(suffix) - 1
            name = f"{stem[:keep]}.{suffix}"
        else:
            name = name[:180]
    return name


def sanitize_folder_name(value: str | None) -> str | None:
    """Normalize and validate a folder name, or return None."""
    name = unicodedata.normalize("NFC", value or "")
    name = name.replace("/", "-").replace("\\", "-")
    name = _CONTROL_RE.sub(" ", name)
    name = _BIDI_RE.sub("", name)
    name = " ".join(name.split())
    if not name or name in {".", ".."}:
        return None
    return name[:MAX_FOLDER_NAME_LENGTH].strip()


def sanitize_note(value: str | None) -> str:
    """Normalize a public file note. Notes are plain text, never HTML."""
    note = unicodedata.normalize("NFC", value or "")
    note = note.replace("\r\n", "\n").replace("\r", "\n")
    note = _NOTE_CONTROL_RE.sub("", note)
    note = _BIDI_RE.sub("", note)
    note = "\n".join(line.rstrip() for line in note.split("\n")).strip()
    return note[:MAX_NOTE_LENGTH].strip()


def sanitize_relative_file_path(value: str | None) -> tuple[tuple[str, ...], str]:
    """Normalize a browser directory-upload filename.

    Browsers submit a directory selection as multipart filenames containing
    the relative path, for example ``folder/sub/file.txt``. Return
    ``(folder_parts, filename)`` with every component sanitized. Absolute
    paths, empty components and ``.``/``..`` are rejected rather than collapsed
    so a malformed client cannot create surprising trees.
    """
    raw = unicodedata.normalize("NFC", value or "").replace("\\", "/")
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise InvalidName("directory upload contains an invalid path")
    parts = raw.split("/")
    if len(parts) > MAX_FOLDER_DEPTH + 1:
        raise InvalidName("directory upload is nested too deeply")
    if any(part in {"", ".", ".."} for part in parts):
        raise InvalidName("directory upload contains an invalid path")
    folders: list[str] = []
    for part in parts[:-1]:
        clean = sanitize_folder_name(part)
        if not clean:
            raise InvalidName("directory upload contains an invalid folder name")
        folders.append(clean)
    filename = sanitize_filename(parts[-1])
    if not filename:
        raise InvalidName("directory upload contains an invalid filename")
    return tuple(folders), filename


def format_bytes(value: int) -> str:
    size = float(max(0, value))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


class FileStore:
    def __init__(self, root: Path | str, *, read_only: bool = False):
        self.root = Path(root)
        self.read_only = read_only
        self.index_path = self.root / INDEX_NAME
        self.files_dir = self.root / FILES_DIR_NAME
        self.tmp_dir = self.root / TMP_DIR_NAME
        self.lock_path = self.root / LOCK_NAME
        self._cache_key: tuple[int, int, int] | None = None
        self._cache = IndexSnapshot()
        self._thread_lock = threading.RLock()

    # -- layout ---------------------------------------------------------

    def _require_writable(self) -> None:
        if self.read_only:
            raise ReadOnlyStore("this store instance is read-only")

    def ensure_layout(self) -> None:
        self._require_writable()
        self.root.mkdir(parents=True, exist_ok=True)
        self.files_dir.mkdir(mode=0o750, exist_ok=True)
        self.tmp_dir.mkdir(mode=0o750, exist_ok=True)
        for path in (self.root, self.files_dir, self.tmp_dir):
            try:
                path.chmod(0o750)
            except OSError:
                pass
        if not self.index_path.exists():
            self._write_index(IndexSnapshot())

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        self._require_writable()
        with self._thread_lock:
            self.root.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o640)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    # -- index ----------------------------------------------------------

    def _validate_snapshot(self, snapshot: IndexSnapshot) -> None:
        folder_ids = {folder.id for folder in snapshot.folders}
        if len(folder_ids) != len(snapshot.folders):
            raise StoreError("index.json contains duplicate folder ids")
        folder_by_id = {folder.id: folder for folder in snapshot.folders}
        sibling_names: set[tuple[str | None, str]] = set()
        for folder in snapshot.folders:
            if folder.parent_id is not None and folder.parent_id not in folder_ids:
                raise StoreError(f"folder {folder.id} references a missing parent")
            key = (folder.parent_id, folder.name.casefold())
            if key in sibling_names:
                raise StoreError(f"duplicate folder name under one parent: {folder.name}")
            sibling_names.add(key)
        for folder in snapshot.folders:
            seen: set[str] = set()
            current: FolderRecord | None = folder
            while current is not None:
                if current.id in seen:
                    raise StoreError("index.json contains a folder cycle")
                seen.add(current.id)
                current = folder_by_id.get(current.parent_id) if current.parent_id else None
        file_ids = {record.id for record in snapshot.files}
        if len(file_ids) != len(snapshot.files):
            raise StoreError("index.json contains duplicate file ids")
        for record in snapshot.files:
            if record.folder_id is not None and record.folder_id not in folder_ids:
                raise StoreError(f"file {record.id} references a missing folder")

    def _parse_payload(self, payload: Any) -> IndexSnapshot:
        if not isinstance(payload, dict):
            raise StoreError("index.json is not an object")
        version = payload.get("version")
        if version not in {1, INDEX_VERSION}:
            raise StoreError("index.json has an unsupported version")
        raw_folders = payload.get("folders", []) if version >= 2 else []
        records = payload.get("files")
        if not isinstance(raw_folders, list) or not isinstance(records, list):
            raise StoreError("index.json has an invalid structure")
        snapshot = IndexSnapshot(
            folders=tuple(FolderRecord.from_dict(item) for item in raw_folders),
            files=tuple(FileRecord.from_dict(item) for item in records),
        )
        self._validate_snapshot(snapshot)
        return snapshot

    def _read_index_uncached(self) -> IndexSnapshot:
        try:
            raw_text = self.index_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return IndexSnapshot()
        except OSError as exc:
            raise StoreError(f"cannot read index: {exc}") from exc
        if not raw_text.strip():
            raise StoreError("index.json is empty")
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise StoreError(f"index.json is invalid JSON: {exc}") from exc
        return self._parse_payload(payload)

    def _read_index(self, *, use_cache: bool = False) -> IndexSnapshot:
        if not use_cache:
            return self._read_index_uncached()
        try:
            info = self.index_path.stat()
        except FileNotFoundError:
            self._cache = IndexSnapshot()
            self._cache_key = None
            return self._cache
        except OSError as exc:
            raise StoreError(f"cannot stat index: {exc}") from exc
        key = (info.st_mtime_ns, info.st_size, info.st_ino)
        with self._thread_lock:
            if self._cache_key == key:
                return self._cache
            snapshot = self._read_index_uncached()
            self._cache = snapshot
            self._cache_key = key
            return snapshot

    def _write_index(self, snapshot: IndexSnapshot) -> None:
        self._require_writable()
        self._validate_snapshot(snapshot)
        payload = {
            "version": INDEX_VERSION,
            "folders": [folder.to_dict() for folder in snapshot.folders],
            "files": [record.to_dict() for record in snapshot.files],
        }
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".index-", suffix=".tmp", dir=self.root)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o640)
            os.replace(tmp_path, self.index_path)
            try:
                dir_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
            self._cache_key = None
        except Exception:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            raise

    def snapshot(self, *, use_cache: bool = False) -> IndexSnapshot:
        return self._read_index(use_cache=use_cache)

    def all_files(self, *, use_cache: bool = False) -> tuple[FileRecord, ...]:
        return self._read_index(use_cache=use_cache).files

    def all_folders(self, *, use_cache: bool = False) -> tuple[FolderRecord, ...]:
        return self._read_index(use_cache=use_cache).folders

    def public_files(self, *, use_cache: bool = True) -> tuple[FileRecord, ...]:
        return tuple(record for record in self._read_index(use_cache=use_cache).files if record.enabled)

    def get(self, file_id: str, *, include_disabled: bool = False) -> FileRecord:
        if not is_valid_id(file_id):
            raise NotFound("invalid file id")
        for record in self._read_index(use_cache=True).files:
            if record.id == file_id:
                if not include_disabled and not record.enabled:
                    raise NotFound("file is disabled")
                return record
        raise NotFound("file not found")

    def get_folder(self, folder_id: str | None) -> FolderRecord:
        if folder_id is None:
            raise NotFound("root is not a folder record")
        if not is_valid_id(folder_id):
            raise NotFound("invalid folder id")
        for folder in self._read_index(use_cache=True).folders:
            if folder.id == folder_id:
                return folder
        raise NotFound("folder not found")

    def folder_path(self, folder_id: str | None) -> tuple[FolderRecord, ...]:
        if folder_id is None:
            return ()
        snapshot = self._read_index(use_cache=True)
        by_id = {folder.id: folder for folder in snapshot.folders}
        folder = by_id.get(folder_id)
        if folder is None:
            raise NotFound("folder not found")
        path: list[FolderRecord] = []
        seen: set[str] = set()
        while folder is not None:
            if folder.id in seen:
                raise StoreError("folder cycle")
            seen.add(folder.id)
            path.append(folder)
            folder = by_id.get(folder.parent_id) if folder.parent_id else None
        return tuple(reversed(path))

    def folder_label(self, folder_id: str | None) -> str:
        if folder_id is None:
            return "Root"
        return " / ".join(folder.name for folder in self.folder_path(folder_id))

    def folder_is_protected(self, folder_id: str | None) -> bool:
        if folder_id is None:
            return False
        return any(folder.protected for folder in self.folder_path(folder_id))

    def protected_folder_ids(self) -> frozenset[str]:
        snapshot = self._read_index(use_cache=True)
        by_id = {folder.id: folder for folder in snapshot.folders}
        protected: set[str] = set()
        for folder in snapshot.folders:
            current: FolderRecord | None = folder
            seen: set[str] = set()
            while current is not None:
                if current.id in seen:
                    raise StoreError("folder cycle")
                seen.add(current.id)
                if current.protected:
                    protected.add(folder.id)
                    break
                current = by_id.get(current.parent_id) if current.parent_id else None
        return frozenset(protected)

    def set_folder_protected(self, folder_id: str, protected: bool) -> FolderRecord:
        self._require_writable()
        with self._exclusive():
            snapshot = self._read_index_uncached()
            target = next((folder for folder in snapshot.folders if folder.id == folder_id), None)
            if target is None:
                raise NotFound("folder not found")
            updated = tuple(
                FolderRecord(
                    id=folder.id,
                    name=folder.name,
                    parent_id=folder.parent_id,
                    created_at=folder.created_at,
                    protected=protected,
                )
                if folder.id == folder_id
                else folder
                for folder in snapshot.folders
            )
            self._write_index(IndexSnapshot(folders=updated, files=snapshot.files))
        self._cache_key = None
        return next(folder for folder in updated if folder.id == folder_id)

    def folder_options(
        self, *, use_cache: bool = True
    ) -> tuple[list[tuple[FolderRecord, int, str]], list[tuple[FolderRecord, int, str]]]:
        """Return ``(tree_options, flat_options)``.

        Each item is ``(folder, depth, path_label)``. The first list is ordered
        depth-first for selects; the second is a flat sorted list for tables.
        """
        snapshot = self._read_index(use_cache=use_cache)
        children: dict[str | None, list[FolderRecord]] = {}
        for folder in snapshot.folders:
            children.setdefault(folder.parent_id, []).append(folder)
        for items in children.values():
            items.sort(key=lambda item: item.name.casefold())

        tree: list[tuple[FolderRecord, int, str]] = []

        def walk(parent_id: str | None, depth: int, prefix: str) -> None:
            for folder in children.get(parent_id, []):
                label = f"{prefix}{folder.name}"
                tree.append((folder, depth, label))
                walk(folder.id, depth + 1, f"{label} / ")

        walk(None, 0, "")
        flat = sorted(
            tree, key=lambda item: (item[2].casefold(), item[0].id)
        )
        return tree, flat

    def ensure_folder_paths(
        self, parent_id: str | None, paths: set[tuple[str, ...]]
    ) -> dict[tuple[str, ...], str]:
        """Create any missing folders for relative directory-upload paths.

        Existing sibling names are matched case-insensitively, so uploading
        two directories with differently-cased names reuses the first folder
        instead of creating a near-duplicate.
        """
        self._require_writable()
        if not paths:
            return {}
        with self._exclusive():
            snapshot = self._read_index_uncached()
            if parent_id is not None and not any(
                folder.id == parent_id for folder in snapshot.folders
            ):
                raise NotFound("parent folder not found")
            folders = list(snapshot.folders)
            by_parent_name = {
                (folder.parent_id, folder.name.casefold()): folder for folder in folders
            }
            result: dict[tuple[str, ...], str] = {}
            created = False
            for path in sorted(paths, key=lambda item: (len(item), item)):
                if len(path) > MAX_FOLDER_DEPTH:
                    raise InvalidName("directory upload is nested too deeply")
                current = parent_id
                for part in path:
                    clean = sanitize_folder_name(part)
                    if not clean:
                        raise InvalidName("directory upload contains an invalid folder name")
                    key = (current, clean.casefold())
                    existing = by_parent_name.get(key)
                    if existing is not None:
                        current = existing.id
                        continue
                    record = FolderRecord(
                        id=new_id(),
                        name=clean,
                        parent_id=current,
                        created_at=utc_now(),
                    )
                    folders.append(record)
                    by_parent_name[key] = record
                    current = record.id
                    created = True
                if current is None:
                    raise InvalidName("directory upload has an empty path")
                result[path] = current
            if created:
                self._write_index(
                    IndexSnapshot(folders=tuple(folders), files=snapshot.files)
                )
        self._cache_key = None
        return result

    def folder_descendant_ids(
        self, folder_id: str, *, include_self: bool = False
    ) -> frozenset[str]:
        snapshot = self._read_index(use_cache=True)
        self.get_folder(folder_id)
        found = self._descendant_ids(folder_id, snapshot)
        if not include_self:
            found = found - {folder_id}
        return frozenset(found)

    def _descendant_ids(self, folder_id: str, snapshot: IndexSnapshot) -> set[str]:
        children: dict[str | None, list[str]] = {}
        for folder in snapshot.folders:
            children.setdefault(folder.parent_id, []).append(folder.id)
        found = {folder_id}
        stack = [folder_id]
        while stack:
            current = stack.pop()
            for child in children.get(current, []):
                if child not in found:
                    found.add(child)
                    stack.append(child)
        return found

    def folder_summaries(
        self,
        parent_id: str | None,
        *,
        public_only: bool,
        exclude_protected: bool = False,
    ) -> tuple[FolderSummary, ...]:
        snapshot = self._read_index(use_cache=True)
        if parent_id is not None:
            self.get_folder(parent_id)
        protected_ids = self.protected_folder_ids() if exclude_protected else frozenset()
        children = [folder for folder in snapshot.folders if folder.parent_id == parent_id]
        children.sort(key=lambda folder: folder.name.casefold())
        summaries: list[FolderSummary] = []
        for folder in children:
            subtree = self._descendant_ids(folder.id, snapshot)
            files = [
                record
                for record in snapshot.files
                if record.folder_id in subtree
                and (record.enabled or not public_only)
                and record.folder_id not in protected_ids
            ]
            direct_children = sum(
                1 for candidate in snapshot.folders if candidate.parent_id == folder.id
            )
            summaries.append(
                FolderSummary(
                    folder=folder,
                    depth=len(self.folder_path(folder.id)),
                    path=self.folder_label(folder.id),
                    file_count=len(files),
                    total_bytes=sum(record.size for record in files),
                    child_count=direct_children,
                    protected=self.folder_is_protected(folder.id),
                )
            )
        return tuple(summaries)

    def folder_contents(
        self,
        folder_id: str | None,
        *,
        public_only: bool,
        exclude_protected: bool = False,
    ) -> tuple[FolderRecord | None, tuple[FolderSummary, ...], tuple[FileRecord, ...]]:
        snapshot = self._read_index(use_cache=True)
        current = self.get_folder(folder_id) if folder_id is not None else None
        files = tuple(
            record
            for record in snapshot.files
            if record.folder_id == folder_id and (record.enabled or not public_only)
        )
        return (
            current,
            self.folder_summaries(
                folder_id, public_only=public_only, exclude_protected=exclude_protected
            ),
            files,
        )

    def files_in_subtree(
        self, folder_id: str, *, public_only: bool
    ) -> tuple[FileRecord, ...]:
        snapshot = self._read_index(use_cache=True)
        self.get_folder(folder_id)
        subtree = self._descendant_ids(folder_id, snapshot)
        return tuple(
            record
            for record in snapshot.files
            if record.folder_id in subtree and (record.enabled or not public_only)
        )

    def add_records(self, records: list[FileRecord]) -> None:
        self._require_writable()
        if not records:
            return
        ids = [record.id for record in records]
        if len(set(ids)) != len(ids):
            raise StoreError("duplicate ids in upload batch")
        with self._exclusive():
            snapshot = self._read_index_uncached()
            folder_ids = {folder.id for folder in snapshot.folders}
            for record in records:
                if record.folder_id is not None and record.folder_id not in folder_ids:
                    raise NotFound("folder not found")
            if set(ids) & {record.id for record in snapshot.files}:
                raise StoreError("file id collision")
            self._write_index(
                IndexSnapshot(folders=snapshot.folders, files=tuple(records) + snapshot.files)
            )
        self._cache_key = None

    def update_file(
        self, file_id: str, *, folder_id: str | None, note: str
    ) -> FileRecord:
        self._require_writable()
        clean_note = sanitize_note(note)
        with self._exclusive():
            snapshot = self._read_index_uncached()
            if folder_id is not None and not any(
                folder.id == folder_id for folder in snapshot.folders
            ):
                raise NotFound("folder not found")
            updated: list[FileRecord] = []
            found: FileRecord | None = None
            for record in snapshot.files:
                if record.id == file_id:
                    record = FileRecord(
                        id=record.id,
                        name=record.name,
                        size=record.size,
                        sha256=record.sha256,
                        created_at=record.created_at,
                        enabled=record.enabled,
                        folder_id=folder_id,
                        note=clean_note,
                    )
                    found = record
                updated.append(record)
            if found is None:
                raise NotFound("file not found")
            self._write_index(IndexSnapshot(folders=snapshot.folders, files=tuple(updated)))
        self._cache_key = None
        return found

    def move_files(self, file_ids: list[str], folder_id: str | None) -> list[FileRecord]:
        self._require_writable()
        unique_ids = list(dict.fromkeys(file_ids))
        if not unique_ids:
            raise InvalidName("select at least one file")
        with self._exclusive():
            snapshot = self._read_index_uncached()
            if folder_id is not None and not any(
                folder.id == folder_id for folder in snapshot.folders
            ):
                raise NotFound("folder not found")
            wanted = set(unique_ids)
            found: dict[str, FileRecord] = {}
            updated: list[FileRecord] = []
            for record in snapshot.files:
                if record.id in wanted:
                    record = FileRecord(
                        id=record.id,
                        name=record.name,
                        size=record.size,
                        sha256=record.sha256,
                        created_at=record.created_at,
                        enabled=record.enabled,
                        folder_id=folder_id,
                        note=record.note,
                    )
                    found[record.id] = record
                updated.append(record)
            if len(found) != len(wanted):
                raise NotFound("one or more files were not found")
            self._write_index(IndexSnapshot(folders=snapshot.folders, files=tuple(updated)))
        self._cache_key = None
        return [found[file_id] for file_id in unique_ids]

    def set_enabled(self, file_id: str, enabled: bool) -> FileRecord:
        self._require_writable()
        with self._exclusive():
            snapshot = self._read_index_uncached()
            updated: list[FileRecord] = []
            found: FileRecord | None = None
            for record in snapshot.files:
                if record.id == file_id:
                    record = FileRecord(
                        id=record.id,
                        name=record.name,
                        size=record.size,
                        sha256=record.sha256,
                        created_at=record.created_at,
                        enabled=enabled,
                        folder_id=record.folder_id,
                        note=record.note,
                    )
                    found = record
                updated.append(record)
            if found is None:
                raise NotFound("file not found")
            self._write_index(IndexSnapshot(folders=snapshot.folders, files=tuple(updated)))
        self._cache_key = None
        return found

    def delete(self, file_id: str) -> FileRecord:
        self._require_writable()
        with self._exclusive():
            snapshot = self._read_index_uncached()
            target = next((record for record in snapshot.files if record.id == file_id), None)
            if target is None:
                raise NotFound("file not found")
            self._write_index(
                IndexSnapshot(
                    folders=snapshot.folders,
                    files=tuple(record for record in snapshot.files if record.id != file_id),
                )
            )
        self._cache_key = None
        try:
            self.object_path(file_id).unlink(missing_ok=True)
        except OSError:
            logger.warning("could not remove object %s after deleting its index entry", file_id)
        return target

    # -- folders --------------------------------------------------------

    def create_folder(self, name: str, parent_id: str | None) -> FolderRecord:
        self._require_writable()
        clean_name = sanitize_folder_name(name)
        if not clean_name:
            raise InvalidName("folder name is required")
        with self._exclusive():
            snapshot = self._read_index_uncached()
            if parent_id is not None and not any(
                folder.id == parent_id for folder in snapshot.folders
            ):
                raise NotFound("parent folder not found")
            for folder in snapshot.folders:
                if folder.parent_id == parent_id and folder.name.casefold() == clean_name.casefold():
                    raise InvalidName("a folder with that name already exists here")
            record = FolderRecord(
                id=new_id(),
                name=clean_name,
                parent_id=parent_id,
                created_at=utc_now(),
            )
            self._write_index(
                IndexSnapshot(folders=snapshot.folders + (record,), files=snapshot.files)
            )
        self._cache_key = None
        return record

    def rename_folder(self, folder_id: str, name: str) -> FolderRecord:
        self._require_writable()
        clean_name = sanitize_folder_name(name)
        if not clean_name:
            raise InvalidName("folder name is required")
        with self._exclusive():
            snapshot = self._read_index_uncached()
            target = next((folder for folder in snapshot.folders if folder.id == folder_id), None)
            if target is None:
                raise NotFound("folder not found")
            for folder in snapshot.folders:
                if (
                    folder.id != folder_id
                    and folder.parent_id == target.parent_id
                    and folder.name.casefold() == clean_name.casefold()
                ):
                    raise InvalidName("a folder with that name already exists here")
            updated = tuple(
                FolderRecord(
                    id=folder.id,
                    name=clean_name,
                    parent_id=folder.parent_id,
                    created_at=folder.created_at,
                    protected=folder.protected,
                )
                if folder.id == folder_id
                else folder
                for folder in snapshot.folders
            )
            self._write_index(IndexSnapshot(folders=updated, files=snapshot.files))
        self._cache_key = None
        return next(folder for folder in updated if folder.id == folder_id)

    def move_folder(self, folder_id: str, parent_id: str | None) -> FolderRecord:
        self._require_writable()
        with self._exclusive():
            snapshot = self._read_index_uncached()
            target = next((folder for folder in snapshot.folders if folder.id == folder_id), None)
            if target is None:
                raise NotFound("folder not found")
            by_id = {folder.id: folder for folder in snapshot.folders}
            if parent_id is not None:
                parent = by_id.get(parent_id)
                if parent is None:
                    raise NotFound("parent folder not found")
                current: FolderRecord | None = parent
                seen: set[str] = set()
                while current is not None:
                    if current.id == folder_id:
                        raise InvalidName("cannot move a folder into itself or a descendant")
                    if current.id in seen:
                        raise StoreError("folder cycle")
                    seen.add(current.id)
                    current = by_id.get(current.parent_id) if current.parent_id else None
            for folder in snapshot.folders:
                if (
                    folder.id != folder_id
                    and folder.parent_id == parent_id
                    and folder.name.casefold() == target.name.casefold()
                ):
                    raise InvalidName("a folder with that name already exists in the destination")
            updated = tuple(
                FolderRecord(
                    id=folder.id,
                    name=folder.name,
                    parent_id=parent_id,
                    created_at=folder.created_at,
                    protected=folder.protected,
                )
                if folder.id == folder_id
                else folder
                for folder in snapshot.folders
            )
            self._write_index(IndexSnapshot(folders=updated, files=snapshot.files))
        self._cache_key = None
        return next(folder for folder in updated if folder.id == folder_id)

    def delete_folder(self, folder_id: str) -> FolderRecord:
        self._require_writable()
        with self._exclusive():
            snapshot = self._read_index_uncached()
            target = next((folder for folder in snapshot.folders if folder.id == folder_id), None)
            if target is None:
                raise NotFound("folder not found")
            if any(folder.parent_id == folder_id for folder in snapshot.folders):
                raise FolderNotEmpty("folder has child folders")
            if any(record.folder_id == folder_id for record in snapshot.files):
                raise FolderNotEmpty("folder has files")
            self._write_index(
                IndexSnapshot(
                    folders=tuple(folder for folder in snapshot.folders if folder.id != folder_id),
                    files=snapshot.files,
                )
            )
        self._cache_key = None
        return target

    # -- objects --------------------------------------------------------

    def object_path(self, file_id: str) -> Path:
        if not is_valid_id(file_id):
            raise NotFound("invalid file id")
        return self.files_dir / file_id

    def finalize_upload(self, temp_path: Path, file_id: str) -> Path:
        self._require_writable()
        if not is_valid_id(file_id):
            raise StoreError("invalid generated file id")
        target = self.object_path(file_id)
        os.chmod(temp_path, 0o640)
        os.replace(temp_path, target)
        return target

    def verify_object(self, record: FileRecord) -> Path:
        """Return the object path after checking it is a regular, non-symlink file."""
        path = self.object_path(record.id)
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise NotFound("file object is missing") from exc
        except OSError as exc:
            raise StoreError(f"cannot stat file object: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise StoreError("file object is not a regular file")
        if info.st_size != record.size:
            raise StoreError("file object size does not match the index")
        return path

    def cleanup_temp(self, *, older_than_seconds: int = 24 * 60 * 60) -> int:
        self._require_writable()
        removed = 0
        now = datetime.now(UTC).timestamp()
        try:
            entries = list(self.tmp_dir.iterdir())
        except FileNotFoundError:
            return 0
        for entry in entries:
            try:
                if entry.is_file() and now - entry.stat().st_mtime > older_than_seconds:
                    entry.unlink()
                    removed += 1
            except OSError:
                continue
        return removed

    def stats(self) -> dict[str, int]:
        snapshot = self._read_index(use_cache=False)
        enabled = sum(1 for record in snapshot.files if record.enabled)
        total_bytes = sum(record.size for record in snapshot.files)
        try:
            disk = shutil.disk_usage(self.root)
            free_bytes = disk.free
        except OSError:
            free_bytes = 0
        return {
            "count": len(snapshot.files),
            "enabled": enabled,
            "disabled": len(snapshot.files) - enabled,
            "folders": len(snapshot.folders),
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
        }
