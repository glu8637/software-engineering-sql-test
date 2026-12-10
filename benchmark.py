import csv
import hashlib
import hmac
import json
import math
import os
import platform
import sqlite3
import statistics
import time

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROWS = 50_000
REPEATS = 9
WARMUP = 2
KEY = hashlib.sha256(b"semester-research-benchmark-key").digest()
DET_KEY = hashlib.sha256(b"semester-research-deterministic-key").digest()
DIR = os.path.dirname(os.path.abspath(__file__))


def elapsed_ms(func):
    start = time.perf_counter_ns()
    result = func()
    return (time.perf_counter_ns() - start) / 1_000_000, result


def timings(func):
    for _ in range(WARMUP):
        func()
    values = []
    result = None
    for _ in range(REPEATS):
        ms, result = elapsed_ms(func)
        values.append(ms)
    ordered = sorted(values)
    p95_rank = max(1, math.ceil(0.95 * len(ordered)))
    p95 = ordered[p95_rank - 1]
    return {
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(p95, 3),
        "min_ms": round(min(values), 3),
        "max_ms": round(max(values), 3),
    }


det_token = lambda text: hmac.new(
    DET_KEY, text.encode("utf-8"), hashlib.sha256
).digest()


def encrypt_number(value):
    nonce = os.urandom(12)
    return nonce + AESGCM(KEY).encrypt(nonce, str(value).encode("ascii"), None)


def decrypt_number(blob):
    nonce, ciphertext = blob[:12], blob[12:]
    return int(AESGCM(KEY).decrypt(nonce, ciphertext, None).decode("ascii"))


def main():
    db_path = os.path.join(DIR, "benchmark.sqlite")
    if os.path.exists(db_path):
        os.remove(db_path)
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA temp_store=MEMORY")
    con.executescript("""
        CREATE TABLE plain(
            id INTEGER PRIMARY KEY, account_id INTEGER, amount INTEGER, category TEXT
        );
        CREATE TABLE det(
            id INTEGER PRIMARY KEY, account_token BLOB, amount_tag BLOB, category BLOB
        );
        CREATE INDEX det_account_idx ON det(account_token);
        CREATE TABLE opaque(
            id INTEGER PRIMARY KEY, account_cipher BLOB, amount_cipher BLOB,
            category_cipher BLOB
        );
    """)

    plain_rows = []
    det_rows = []
    opaque_rows = []
    categories = ("A", "B", "C", "D")
    for i in range(1, ROWS + 1):
        account = ((i * 37) % 1000) + 1
        amount = ((i * 7919) % 10000) + 1
        category = categories[i % len(categories)]
        plain_rows.append((i, account, amount, category))
        det_rows.append((i, det_token(str(account)), det_token(str(amount)),
                         det_token(category)))
        opaque_rows.append((i, encrypt_number(account), encrypt_number(amount),
                            encrypt_number(ord(category))))

    con.executemany("INSERT INTO plain VALUES (?, ?, ?, ?)", plain_rows)
    con.executemany("INSERT INTO det VALUES (?, ?, ?, ?)", det_rows)
    con.executemany("INSERT INTO opaque(id, account_cipher, amount_cipher) VALUES (?, ?, ?)",
                    [(row[0], row[1], row[2]) for row in opaque_rows])
    con.commit()

    point_plain = lambda: con.execute(
        "SELECT id, amount FROM plain WHERE account_id = ?",
        (424,)
    ).fetchall()
    point_det = lambda: con.execute(
        "SELECT id FROM det WHERE account_token = ?", (det_token("424"),)
    ).fetchall()

    def point_opaque():
        matches = []
        for row_id, account_blob, amount_blob in con.execute(
            "SELECT id, account_cipher, amount_cipher FROM opaque"
        ):
            if decrypt_number(account_blob) == 424:
                matches.append((row_id, decrypt_number(amount_blob)))
        return matches

    range_plain = lambda: con.execute(
        "SELECT COUNT(*), AVG(amount) FROM plain WHERE amount BETWEEN 4000 AND 6000"
    ).fetchone()
    def range_opaque():
        count = 0
        total = 0
        for (amount_blob,) in con.execute("SELECT amount_cipher FROM opaque"):
            amount = decrypt_number(amount_blob)
            if 4000 <= amount <= 6000:
                count += 1
                total += amount
        return count, (total / count if count else None)

    aggregate_plain = lambda: con.execute(
        "SELECT SUM(amount), AVG(amount) FROM plain"
    ).fetchone()
    def aggregate_opaque():
        values = [decrypt_number(row[0]) for row in con.execute(
            "SELECT amount_cipher FROM opaque"
        )]
        return sum(values), sum(values) / len(values)

    join_plain = lambda: con.execute("""
        SELECT COUNT(*) FROM plain p JOIN plain j
        ON p.account_id = j.account_id
        WHERE p.id <= 100 AND j.id > 100
    """).fetchone()
    def join_det():
        return con.execute("""
            SELECT COUNT(*) FROM det p JOIN det j
            ON p.account_token = j.account_token
            WHERE p.id <= 100 AND j.id > 100
        """).fetchone()

    def join_opaque():
        accounts = {}
        for row_id, account_blob in con.execute("SELECT id, account_cipher FROM opaque"):
            account = decrypt_number(account_blob)
            accounts.setdefault(account, []).append(row_id)
        count = 0
        for row_id in range(1, 101):
            account = decrypt_number(con.execute(
                "SELECT account_cipher FROM opaque WHERE id = ?", (row_id,)
            ).fetchone()[0])
            count += sum(1 for other in accounts[account] if other > 100)
        return count

    results = {
        "rows": ROWS,
        "repeats": REPEATS,
        "environment": {
            "python": os.sys.version.split()[0],
            "sqlite": sqlite3.sqlite_version,
            "cryptography": cryptography.__version__,
            "platform": platform.platform(),
            "processor": platform.processor(),
            "machine": platform.machine(),
        },
        "point_lookup": {
            "plaintext": timings(point_plain),
            "deterministic_tag": timings(point_det),
            "aes_gcm_full_scan": timings(point_opaque),
        },
        "range_filter": {
            "plaintext": timings(range_plain),
            "aes_gcm_full_scan": timings(range_opaque),
        },
        "aggregate": {
            "plaintext": timings(aggregate_plain),
            "aes_gcm_full_scan": timings(aggregate_opaque),
        },
        "join": {
            "plaintext": timings(join_plain),
            "deterministic_tag": timings(join_det),
            "aes_gcm_full_scan": timings(join_opaque),
        },
        "database_bytes": os.path.getsize(db_path),
        "observed_security": {
            "plaintext": "No data confidentiality in storage or query processing.",
            "deterministic_tag": "Equality and frequency visible; no range or numeric aggregate.",
            "aes_gcm_full_scan": "No equality/order visible in storage; range and aggregate require client scan/decryption.",
        },
    }

    with open(os.path.join(DIR, "benchmark_results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    with open(os.path.join(DIR, "benchmark_results.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["operation", "mode", "median_ms", "p95_ms"])
        for operation, modes in results.items():
            if isinstance(modes, dict) and all(isinstance(v, dict) and "median_ms" in v for v in modes.values()):
                for mode, values in modes.items():
                    writer.writerow([operation, mode, values["median_ms"], values["p95_ms"]])

    con.close()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
