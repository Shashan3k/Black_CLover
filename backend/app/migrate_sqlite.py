"""Copy the local scanner history into an empty PostgreSQL schema."""

import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from psycopg import sql

from . import config, db

TABLES = ("scans", "tool_traces", "findings", "prompt_cache")


def migrate(path: Path) -> dict[str, int]:
    if not config.DATABASE_URL:
        raise ValueError("Set DATABASE_URL for the PostgreSQL destination.")
    source_uri = path.resolve(strict=True).as_uri() + "?mode=ro"
    counts = {}
    with closing(sqlite3.connect(source_uri, uri=True)) as source:
        source.execute("BEGIN")
        db.initialize()
        with db.open_postgres() as target:
            db.select_postgres_schema(target)
            target.execute("SET LOCAL lock_timeout TO '5s'")
            target.execute("LOCK TABLE scans, tool_traces, findings, prompt_cache IN ACCESS EXCLUSIVE MODE")
            for table in TABLES:
                occupied = target.execute(f"SELECT EXISTS (SELECT 1 FROM {table}) AS occupied").fetchone()
                if occupied["occupied"]:
                    raise ValueError("The destination already contains scanner data.")

            for table in TABLES:
                rows = source.execute(f"SELECT * FROM {table}")
                columns = [column[0] for column in rows.description]
                insert = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    sql.Identifier(table),
                    sql.SQL(", ").join(map(sql.Identifier, columns)),
                    sql.SQL(", ").join([sql.Placeholder()] * len(columns)),
                )
                with target.cursor() as cursor:
                    cursor.executemany(insert, rows)
                    counts[table] = cursor.rowcount
                if "id" in columns:
                    next_id = target.execute(f"SELECT COALESCE(MAX(id), 0) + 1 AS id FROM {table}").fetchone()["id"]
                    target.execute(sql.SQL("ALTER TABLE {} ALTER COLUMN id RESTART WITH {}").format(
                        sql.Identifier(table), sql.Literal(next_id)
                    ))
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    legacy_path = config.BACKEND / os.getenv("SCANNER_DB_PATH", "data/scanner.sqlite3")
    parser.add_argument("--sqlite-path", type=Path, default=legacy_path)
    args = parser.parse_args()
    try:
        counts = migrate(args.sqlite_path)
    except (FileNotFoundError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    for table, count in counts.items():
        print(f"{table}: {count} rows imported")


if __name__ == "__main__":
    main()
