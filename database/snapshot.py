"""Create or restore a verified SQLite copy without replacing an existing file."""
import argparse
import os
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time


def copy_database(source: Path, destination: Path, *, timeout=120):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    if any(Path(str(destination) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("Destination contains SQLite sidecars")
    deadline = time.monotonic() + timeout

    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise TimeoutError("Snapshot exceeded time limit")

    uri = source.resolve(strict=True).as_uri() + "?mode=ro"
    with TemporaryDirectory(dir=destination.parent) as staging:
        tmp = Path(staging) / "snapshot.db"
        with closing(sqlite3.connect(uri, uri=True)) as src, closing(sqlite3.connect(tmp)) as dest:
            src.execute("PRAGMA trusted_schema=OFF")
            dest.execute("PRAGMA trusted_schema=OFF")
            src.backup(dest, pages=256, progress=progress)
            dest.execute("PRAGMA journal_mode=DELETE")
            if dest.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("Snapshot failed integrity check")
            names = {r[0] for r in dest.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"alerts", "system_metrics"} <= names:
                raise ValueError("Missing SOC tables")
            for table in ("alerts", "system_metrics"):
                dest.execute(f"SELECT timestamp FROM {table} LIMIT 1")
        tmp.chmod(0o600)
        # Atomic publication with no replacement, including concurrent backups.
        os.link(tmp, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        copy_database(args.source, args.destination)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Snapshot failed: {error}\n")
