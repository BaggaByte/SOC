"""Exercise the read-only UI with synthetic records and no network collectors."""
import os
from pathlib import Path
import tempfile
import subprocess
import sys

from streamlit.testing.v1 import AppTest
from database import DBManager


def main():
    os.environ.pop("SOC_PREVIEW_TOOLS", None)
    with tempfile.TemporaryDirectory() as folder:
        db_path = str(Path(folder) / "test.db")
        os.environ["SOC_DB_PATH"] = db_path
        db = DBManager(db_path)
        db.insert_sys_metrics(30, 50, 70, 0, 0, 1)
        db.insert_alert("HIGH", "Example", "192.0.2.1", "192.0.2.2", "Fixture", "T0001", 80)
        db.conn.close()
        # Let the process holding Streamlit's SQLite cache exit before cleanup on Windows.
        subprocess.run([sys.executable, __file__, "--render"], check=True, timeout=120)


def render():
    ui = AppTest.from_file("app.py", default_timeout=60).run()
    assert not ui.exception, ui.exception
    assert len(ui.dataframe) >= 2
    assert ui.dataframe[-1].value.iloc[0]["DESCRIPTION"] == "Fixture"
    ui.text_input[0].set_value(".*").run()
    assert not ui.exception, ui.exception
    assert any("No alert records" in notice.value for notice in ui.info)


if __name__ == "__main__":
    if sys.argv[1:] == ["--render"]:
        render()
    else:
        main()
