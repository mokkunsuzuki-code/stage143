# QSP Protocol – Stage143
MIT License © 2025 Motohiro Suzuki

## What is Stage143?
Stage143 represents a transition from simulated cryptographic components
to a REAL post-quantum signature backend inside the QSP protocol.

This stage focuses on **correctness, stability, and measurement**, not optimization.

## Highlights
- REAL SPHINCS+ via PQClean
- Dynamic backend switching (policy-based)
- Async TCP client/server
- Deterministic benchmark runner
- Clean protocol/crypto separation

## Directory Structure
stage143/
├─ api/ # Async client/server
├─ transport/ # Frame format and validation
├─ qsp_core/ # Crypto abstraction and policies
├─ diagnostics/ # Benchmark utilities
├─ bench/ # Benchmark scripts
├─ vendor/ # PQClean (external)
├─ run_server143.py
├─ run_client143.py
├─ run_bench143_text.py

bash
コードをコピーする

## Running (REAL SPHINCS+)
```bash
export QSP_SIGNATURE_BACKEND=real
export QSP_SPHINCS_DYLIB=/path/to/libpqclean_sphincs.dylib
export QSP_PQCLEAN_SCHEME=sphincs-sha2-256f-simple

python3 run_server143.py
python3 run_client143.py
Benchmark
bash
コードをコピーする
python3 run_bench143_text.py
Outputs:

mean / p50 / p95 latency

deterministic JSON result

Design Philosophy
Prefer explicit failure over silent recovery

Protocol correctness before performance

Cryptography as a replaceable backend, not a dependency

Intended Audience
Researchers in post-quantum cryptography

Protocol designers

Security engineers evaluating PQ integration

License
MIT License © 2025 Motohiro Suzuki