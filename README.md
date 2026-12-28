# SOC | Local telemetry prototype

SQLite creates a fresh database on first use. Keep soc_data.db and its journals local. Back up your data before changing branches. Earlier Git history may still contain a previous database.

Run `python -m unittest discover -s tests -v` with Python 3.13. The suite covers concurrent collection, alert writes and deterministic ordering in memory. No special privileges or network access are needed.

The dashboard and daemon remain experimental. Storage checks cover neither live capture nor external integrations.
