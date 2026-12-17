from __future__ import annotations

import hashlib
import json

import pytest

from app.store import (
    FileRecord,
    FileStore,
    FolderNotEmpty,
    InvalidName,
    NotFound,
    ReadOnlyStore,
    StoreError,
    format_bytes,
    new_id,
    sanitize_filename,
    sanitize_folder_name,
    sanitize_note,
    sanitize_relative_file_path,
    utc_now,
)


def test_layout_and_empty_index(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    assert store.index_path.is_file()
    assert store.files_dir.is_dir()
    assert store.tmp_dir.is_dir()
    assert store.all_files() == ()
    assert store.stats()["count"] == 0


def test_filename_sanitization():
    assert sanitize_filename("../../evil.txt") == "evil.txt"
    assert sanitize_filename(r"C:\temp\report.pdf") == "report.pdf"
    assert sanitize_filename("a\x00b\nc.txt") == "abc.txt"
    assert sanitize_filename("..") == "file"
    assert sanitize_filename(None) == "file"
    assert len(sanitize_filename("x" * 500 + ".txt")) <= 180
    assert sanitize_filename("\u202eevil.exe") == "evil.exe"


def test_ids_are_random_and_valid():
    first, second = new_id(), new_id()
    assert first != second
    assert len(first) >= 20


def test_read_only_store_refuses_writes(tmp_path):
    writable = FileStore(tmp_path / "data")
    writable.ensure_layout()
    read_only = FileStore(tmp_path / "data", read_only=True)
    with pytest.raises(ReadOnlyStore):
        read_only.ensure_layout()
    assert read_only.all_files() == ()


def test_missing_file_raises_not_found(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    with pytest.raises(NotFound):
        store.get("a" * 22)


def test_corrupt_index_is_reported(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    store.index_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(StoreError):
        store.all_files()


def test_format_bytes():
    assert format_bytes(0) == "0 B"
    assert format_bytes(1024) == "1.0 KiB"
    assert format_bytes(2 * 1024 * 1024) == "2.0 MiB"


def test_timestamp_is_iso_utc():
    value = utc_now()
    assert value.endswith("Z")
    assert "T" in value


def test_folder_names_and_notes():
    assert sanitize_folder_name("  Remote   support ") == "Remote support"
    assert sanitize_folder_name("Windows/Linux") == "Windows-Linux"
    assert sanitize_folder_name("   ") is None
    assert sanitize_note("  line one\r\nline two  ") == "line one\nline two"
    assert len(sanitize_note("x" * 900)) == 500


def test_folder_tree_operations(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    parent = store.create_folder("Remote support", None)
    child = store.create_folder("Windows", parent.id)
    assert store.get_folder(child.id).parent_id == parent.id
    assert store.folder_label(child.id) == "Remote support / Windows"
    with pytest.raises(InvalidName):
        store.create_folder("windows", parent.id)
    with pytest.raises(NotFound):
        store.create_folder("Linux", "not-a-folder-id")
    renamed = store.rename_folder(child.id, "Windows clients")
    assert renamed.name == "Windows clients"
    with pytest.raises(FolderNotEmpty):
        store.delete_folder(parent.id)
    store.delete_folder(child.id)
    store.delete_folder(parent.id)
    assert store.all_folders() == ()


def test_file_can_move_and_carry_a_note(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    folder = store.create_folder("Support", None)
    body = b"data"
    record = FileRecord(
        id=new_id(),
        name="tool.bin",
        size=len(body),
        sha256=hashlib.sha256(body).hexdigest(),
        created_at=utc_now(),
    )
    (store.files_dir / record.id).write_bytes(body)
    store.add_records([record])
    updated = store.update_file(record.id, folder_id=folder.id, note="Windows tool")
    assert updated.folder_id == folder.id
    assert updated.note == "Windows tool"
    assert store.folder_contents(folder.id, public_only=True)[2][0].id == record.id
    with pytest.raises(NotFound):
        store.update_file(record.id, folder_id="not-a-folder-id", note="")


def test_relative_directory_paths():
    assert sanitize_relative_file_path("photos/2026/file.jpg") == (
        ("photos", "2026"),
        "file.jpg",
    )
    assert sanitize_relative_file_path(r"Windows\Tools\tool.exe") == (
        ("Windows", "Tools"),
        "tool.exe",
    )
    for bad in ("", "/absolute/file.txt", "../file.txt", "dir/../file.txt", "dir//file.txt", "dir/"):
        with pytest.raises(InvalidName):
            sanitize_relative_file_path(bad)
    with pytest.raises(InvalidName):
        sanitize_relative_file_path("/".join(["a"] * 17 + ["file.txt"]))


def test_ensure_folder_paths_and_moves(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    paths = {
        ("Remote support",),
        ("Remote support", "Windows"),
        ("Drivers",),
    }
    ids = store.ensure_folder_paths(None, paths)
    assert len(ids) == 3
    assert store.folder_label(ids[("Remote support", "Windows")]) == "Remote support / Windows"
    # Existing sibling names are reused case-insensitively.
    again = store.ensure_folder_paths(None, {("remote support", "windows")})
    assert again[("remote support", "windows")] == ids[("Remote support", "Windows")]
    assert len(store.all_folders()) == 3

    support = ids[("Remote support",)]
    windows = ids[("Remote support", "Windows")]
    drivers = ids[("Drivers",)]
    body = b"x"
    record = FileRecord(
        id=new_id(),
        name="tool.exe",
        size=1,
        sha256=hashlib.sha256(body).hexdigest(),
        created_at=utc_now(),
        folder_id=windows,
    )
    (store.files_dir / record.id).write_bytes(body)
    store.add_records([record])

    moved = store.move_files([record.id], drivers)
    assert moved[0].folder_id == drivers
    assert store.get(record.id).folder_id == drivers

    # Moving a folder under its own descendant is refused.
    with pytest.raises(InvalidName):
        store.move_folder(support, windows)
    # Moving the child folder to root is allowed.
    moved_folder = store.move_folder(windows, None)
    assert moved_folder.parent_id is None
    assert store.folder_label(windows) == "Windows"
    assert support in store.folder_descendant_ids(ids[("Remote support",)], include_self=True)
    assert windows not in store.folder_descendant_ids(ids[("Remote support",)])


def test_move_folder_rejects_duplicate_sibling(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    a = store.create_folder("A", None)
    b = store.create_folder("B", None)
    store.create_folder("Same", a.id)
    store.create_folder("Same", b.id)
    source = next(
        folder for folder in store.all_folders() if folder.name == "Same" and folder.parent_id == a.id
    )
    with pytest.raises(InvalidName):
        store.move_folder(source.id, b.id)


def test_v1_index_is_migrated_on_read(tmp_path):
    store = FileStore(tmp_path / "data")
    store.root.mkdir(parents=True)
    body = b"old"
    file_id = new_id()
    payload = {
        "version": 1,
        "files": [
            {
                "id": file_id,
                "name": "old.txt",
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
                "created_at": utc_now(),
                "enabled": True,
            }
        ],
    }
    store.index_path.write_text(json.dumps(payload), encoding="utf-8")
    snapshot = store.snapshot()
    assert snapshot.folders == ()
    assert snapshot.files[0].folder_id is None
    assert snapshot.files[0].note == ""


def test_folder_protection_inherits_and_survives_rename(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    parent = store.create_folder("Protected", None)
    child = store.create_folder("Child", parent.id)
    store.set_folder_protected(parent.id, True)
    assert store.folder_is_protected(parent.id) is True
    assert store.folder_is_protected(child.id) is True
    assert store.protected_folder_ids() == frozenset({parent.id, child.id})

    renamed = store.rename_folder(parent.id, "Locked")
    assert renamed.protected is True
    assert store.folder_is_protected(child.id) is True

    # Moving a folder out of a protected ancestor removes inherited protection.
    store.move_folder(child.id, None)
    assert store.folder_is_protected(child.id) is False
    store.move_folder(child.id, parent.id)
    assert store.folder_is_protected(child.id) is True

    store.set_folder_protected(child.id, True)
    store.move_folder(child.id, None)
    assert store.folder_is_protected(child.id) is True


def test_folder_summaries_can_exclude_protected_files(tmp_path):
    store = FileStore(tmp_path / "data")
    store.ensure_layout()
    public_folder = store.create_folder("Public", None)
    locked = store.create_folder("Locked", public_folder.id)
    store.set_folder_protected(locked.id, True)
    body = b"x"
    for name, folder_id in (("open.txt", public_folder.id), ("locked.txt", locked.id)):
        record = FileRecord(
            id=new_id(),
            name=name,
            size=len(body),
            sha256=hashlib.sha256(body).hexdigest(),
            created_at=utc_now(),
            folder_id=folder_id,
        )
        (store.files_dir / record.id).write_bytes(body)
        store.add_records([record])
    summaries = store.folder_summaries(
        None, public_only=True, exclude_protected=True
    )
    summary = next(item for item in summaries if item.folder.id == public_folder.id)
    assert summary.protected is False
    assert summary.file_count == 1
    locked_summaries = store.folder_summaries(
        public_folder.id, public_only=True, exclude_protected=True
    )
    assert locked_summaries[0].protected is True
    assert locked_summaries[0].file_count == 0
