import json
import sqlite3

from flightrec.journal import ChainAnchorLog


def _setup_db(tmp_path):
    db_path = tmp_path / "flightrec.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE journal (seq INTEGER PRIMARY KEY, entry_hash TEXT NOT NULL)"
    )
    for seq in range(1, 106):
        conn.execute(
            "INSERT INTO journal (seq, entry_hash) VALUES (?, ?)", (seq, f"hash_{seq}")
        )
    conn.commit()
    return db_path, conn


def test_anchor_detects_silent_tail_truncation(tmp_path):
    db_path, conn = _setup_db(tmp_path)
    anchors = ChainAnchorLog(
        db_path=db_path, hmac_key=b"test-secret-key", anchor_interval=100
    )
    anchors.write_anchor(
        seq=100, entry_hash="hash_100", run_id="run-1", timestamp=1000.0
    )

    assert anchors.verify_latest(conn)["anchor_verified"] is True

    conn.execute("DELETE FROM journal WHERE seq >= 98")
    conn.commit()

    res = anchors.verify_latest(conn)
    assert res["anchor_verified"] is False
    assert res["reason"] == "tail_truncation_detected"


def test_anchor_detects_tampered_anchor_file(tmp_path):
    db_path, conn = _setup_db(tmp_path)
    anchors = ChainAnchorLog(
        db_path=db_path, hmac_key=b"test-secret-key", anchor_interval=100
    )
    rec = anchors.write_anchor(
        seq=100, entry_hash="hash_100", run_id="run-1", timestamp=1000.0
    )

    rec["seq"] = 50
    anchors.anchor_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    res = anchors.verify_latest(conn)
    assert res["anchor_verified"] is False
    assert res["reason"] == "anchor_hmac_invalid"
