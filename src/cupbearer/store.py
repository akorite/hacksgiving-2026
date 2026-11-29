from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .models import ActivityEntry, ChatEntry, Inspection, InspectionStatus


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.airlock_lock_path = path.with_name(path.name + ".airlock-lock")
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.executescript("""
            create table if not exists inspections(id text primary key, status text not null, data text not null, updated_at text not null);
            create table if not exists activity(id integer primary key autoincrement, inspection_id text, action text, detail text, at text);
            create table if not exists processed_boxes(file_id text primary key, sha256 text, outcome text);
            create table if not exists processed_telegram(update_id integer not null unique);
            create table if not exists airlock_state(id integer primary key check(id=1), state text not null);
            create table if not exists airlock_identity(id integer primary key check(id=1), baseline text not null);
            create table if not exists airlock_metrics(id integer primary key check(id=1), incarnations integer not null default 0);
            create table if not exists trust_baseline_claims(vendor_key text primary key, inspection_id text not null, trust_payload text not null default '', committed integer not null default 0, created_at text not null default current_timestamp);
            insert or ignore into airlock_state(id,state) values(1,'clean');
            insert or ignore into airlock_metrics(id,incarnations) values(1,0);
            """)
            self.db.commit()
            columns = {
                row[1] for row in self.db.execute("pragma table_info(trust_baseline_claims)").fetchall()
            }
            if "trust_payload" not in columns:
                self.db.execute("alter table trust_baseline_claims add column trust_payload text not null default ''")
            if "committed" not in columns:
                self.db.execute("alter table trust_baseline_claims add column committed integer not null default 0")
            self.db.commit()

    def save(self, inspection: Inspection) -> Inspection:
        with self.lock:
            self.db.execute("insert or replace into inspections(id,status,data,updated_at) values(?,?,?,?)", (inspection.id, inspection.status.value, inspection.model_dump_json(), inspection.updated_at.isoformat()))
            self.db.commit()
        return inspection

    def get(self, inspection_id: str) -> Inspection | None:
        with self.lock:
            row = self.db.execute("select data from inspections where id=?", (inspection_id,)).fetchone()
        return Inspection.model_validate_json(row["data"]) if row else None

    def find_source(self, source: str, source_id: str, sha256: str | None = None) -> Inspection | None:
        with self.lock:
            row = self.db.execute(
                """select data from inspections
                   where json_extract(data, '$.artifact.source') = ?
                     and json_extract(data, '$.artifact.source_id') = ?
                     and (? is null or json_extract(data, '$.artifact.sha256') = ?)
                   order by updated_at desc limit 1""",
                (source, source_id, sha256, sha256),
            ).fetchone()
        return Inspection.model_validate_json(row["data"]) if row else None

    def find_telegram_reply(self, chat_id: int, message_id: int) -> Inspection | None:
        with self.lock:
            row = self.db.execute(
                """select data from inspections
                   where json_extract(data, '$.telegram_chat_id') = ?
                     and json_extract(data, '$.telegram_message_id') = ?""",
                (chat_id, message_id),
            ).fetchone()
        return Inspection.model_validate_json(row["data"]) if row else None

    def telegram_processed(self, update_id: int) -> bool:
        with self.lock:
            return self.db.execute(
                "select 1 from processed_telegram where update_id=?", (update_id,),
            ).fetchone() is not None

    def mark_telegram_processed(self, update_id: int) -> None:
        with self.lock, self.db:
            self.db.execute("insert or ignore into processed_telegram values (?)", (update_id,))
            self.db.execute(
                """delete from processed_telegram where update_id in (
                       select update_id from processed_telegram order by rowid desc limit -1 offset 2000
                   )""",
            )

    def pending_box_notifications(self) -> list[Inspection]:
        with self.lock:
            rows = self.db.execute(
                """select data from inspections
                   where status in ('held', 'verified')
                     and json_extract(data, '$.artifact.source') = 'box'
                     and json_extract(data, '$.telegram_message_id') is null
                   order by updated_at limit 20""",
            ).fetchall()
        return [Inspection.model_validate_json(row["data"]) for row in rows]

    def list(self, status: InspectionStatus | None = None) -> list[Inspection]:
        with self.lock:
            rows = self.db.execute("select data from inspections where (? is null or status=?) order by updated_at desc", (status.value if status else None, status.value if status else None)).fetchall()
        return [Inspection.model_validate_json(r["data"]) for r in rows]

    def add_chat(self, inspection: Inspection, entry: ChatEntry) -> Inspection:
        inspection.chat.append(entry)
        inspection.touch() if hasattr(inspection, "touch") else None
        return self.save(inspection)

    def processed_box(self, file_id: str, version: str | None = None) -> bool:
        with self.lock:
            row = self.db.execute(
                "select sha256 from processed_boxes where file_id=?", (file_id,),
            ).fetchone()
        return row is not None and (version is None or row["sha256"] == version)

    def mark_box(self, file_id: str, sha256: str, outcome: str) -> None:
        with self.lock:
            self.db.execute("insert or replace into processed_boxes(file_id,sha256,outcome) values(?,?,?)", (file_id, sha256, outcome))
            self.db.commit()

    def activity(self, entry: ActivityEntry) -> None:
        import json
        with self.lock:
            self.db.execute("insert into activity(inspection_id,action,detail,at) values(?,?,?,?)", (entry.inspection_id, entry.action, json.dumps(entry.detail), entry.at.isoformat()))
            self.db.commit()

    def set_airlock_state(self, state: str) -> None:
        with self.lock:
            self.db.execute("update airlock_state set state=? where id=1", (state,))
            self.db.commit()

    def airlock_is_dirty(self) -> bool:
        with self.lock:
            return self.db.execute("select state from airlock_state where id=1").fetchone()["state"] != "clean"

    def claim_airlock(self) -> bool:
        with self.lock, self.db:
            result = self.db.execute(
                "update airlock_state set state='dirty' where id=1 and state='clean'",
            )
        return result.rowcount == 1

    def bind_airlock(self, baseline: str) -> None:
        with self.lock:
            row = self.db.execute("select baseline from airlock_identity where id=1").fetchone()
        if row is not None and row["baseline"] == baseline:
            return
        with self.airlock_guard(), self.lock, self.db:
            self.db.execute("insert or replace into airlock_identity values (1, ?)", (baseline,))
            self.db.execute("update airlock_state set state='dirty' where id=1")

    def increment_incarnation(self) -> int:
        with self.lock:
            self.db.execute("begin immediate")
            try:
                row = self.db.execute(
                    "update airlock_metrics set incarnations = incarnations + 1 where id=1 returning incarnations",
                ).fetchone()
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
        return int(row["incarnations"])

    @contextmanager
    def airlock_guard(self):
        db = sqlite3.connect(self.airlock_lock_path, timeout=0)
        try:
            db.execute("begin immediate")
            yield
        finally:
            db.close()

    def trust_baseline_claim(self, vendor_key: str) -> tuple[str, bool] | None:
        with self.lock:
            row = self.db.execute(
                "select trust_payload, committed from trust_baseline_claims where vendor_key=?", (vendor_key,),
            ).fetchone()
        return (row["trust_payload"], bool(row["committed"])) if row else None

    def mark_trust_baseline_claim(self, vendor_key: str, inspection_id: str, trust_payload: str) -> None:
        with self.lock:
            self.db.execute(
                "insert or ignore into trust_baseline_claims(vendor_key,inspection_id,trust_payload) values(?,?,?)",
                (vendor_key, inspection_id, trust_payload),
            )
            self.db.commit()

    def mark_trust_baseline_committed(self, vendor_key: str) -> None:
        with self.lock:
            self.db.execute(
                "update trust_baseline_claims set committed=1 where vendor_key=?", (vendor_key,),
            )
            self.db.commit()

    def close(self) -> None:
        with self.lock:
            self.db.close()
