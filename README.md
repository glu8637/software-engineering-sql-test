# Database Encryption Benchmark

This directory contains the SQLite benchmark and its results for the database-encryption study.

## Reproduce

Requires Python 3 and the `cryptography` dependency:

```powershell
python -m pip install -r requirements.txt
python benchmark.py
```

The script deterministically generates 50,000 logical records using arithmetic formulas, runs nine measured repetitions after two warm-ups, and rewrites `benchmark.sqlite`, `benchmark_results.json`, and `benchmark_results.csv` in this directory. AES-GCM uses random nonces, so ciphertext bytes differ when the benchmark is rerun. The SQLite database is included as the database snapshot from the recorded run; rerunning the benchmark replaces it. The script records the nearest-rank p95; with nine samples, this equals the maximum observed time.

## Included files

- `benchmark.py`: data generation and timing harness
- `benchmark_results.csv`: tabular timing results
- `benchmark_results.json`: detailed timing and environment results
- `benchmark.sqlite`: generated database snapshot
- `requirements.txt`: Python dependency

The records are synthetic. The fixed keys in the benchmark are for reproducibility only and must not be used to protect real data. The benchmark is a local SQLite prototype, not a production encrypted database or a formal security evaluation.
