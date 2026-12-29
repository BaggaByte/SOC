# SOC | Local telemetry prototype

SQLite creates a fresh database on first use. Keep soc_data.db and its journals local. Back up your data before changing branches. Earlier Git history contains a previous database. Treat it as potentially sensitive until reviewed.

Run `python -m unittest discover -s tests -v` with Python 3.13. The suite covers concurrent collection, alert writes and deterministic ordering in memory. No special privileges or network access are needed.

The dashboard and daemon remain experimental. Storage checks cover neither live capture nor external integrations.

## Local dashboard

Install the dashboard dependencies with `python -m pip install -r requirements-dashboard.txt`. Start with `python -m streamlit run app.py --server.address 127.0.0.1` in the directory containing your private local database. Use SOC_DB_PATH to select a specific SQLite database. Keep this single-user dashboard on loopback. Run `python dashboard_smoke.py` to exercise the dashboard on synthetic data. The default view uses stored telemetry and supports a JSON download of the displayed rows. It does not send notifications, create tickets or infer blocking outcomes. The dashboard opens an existing store read-only and refuses missing or incompatible files. Only the writer initializes tables. Restart the dashboard when replacing a database file.

Alerts use local timestamps. Preserve the original host time zone when reviewing a database. The charts use the last day of records, with the displayed limits. An empty feed says nothing about collection health.

### Recover local dashboard data

Run python -m database.snapshot /private/live.db /encrypted/backup.db to create a new verified copy using the SQLite backup API. Use a private directory outside Git on a filesystem supporting hard links. Restrict access using the host ACLs. Include backups in your data retention policy.

For recovery, stop writers and the dashboard. Run python -m database.snapshot /encrypted/backup.db /private/restored.db and point SOC_DB_PATH to the new file. Check the time range and counts before switching writers. Preserve the original for rollback. Only use trusted backups. A historical database in Git is unsuitable as a recovery source.
