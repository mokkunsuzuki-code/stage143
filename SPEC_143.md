# Stage143 Specification
MIT License © 2025 Motohiro Suzuki

## Title
Stage143: QSP Protocol – REAL SPHINCS+ Backend Integration & Benchmark Validation

## Overview
Stage143 integrates a REAL post-quantum digital signature backend (SPHINCS+) into the QSP protocol,
transitioning from stub-based cryptographic interfaces to a dynamically linked PQClean implementation.

This stage validates:
- Policy-based signature backend switching
- REAL SPHINCS+ handshake execution
- Protocol-level stability under invalid frame input
- Deterministic benchmark measurement

## Key Features
- SPHINCS+ (hash-based, stateless PQ signature)
- PQClean dynamic library backend (ctypes)
- Signature backend policy: STUB / REAL
- Async client-server architecture
- Strict frame validation and fail-fast behavior

## Scope
Included:
- Handshake authentication with SPHINCS+
- Frame parsing and validation
- Benchmark measurement (latency, distribution)
- Deterministic execution via environment configuration

Excluded:
- Rekeying
- Production key distribution
- Long-session throughput optimization
- Formal fuzz coverage metrics

## Architecture
- api/: async client/server
- transport/: protocol framing and validation
- qsp_core/: cryptographic abstraction, policies, loaders
- vendor/: PQClean (external dependency)
- diagnostics/: benchmark utilities

## Security Rationale
SPHINCS+ was selected due to:
- Conservative security assumptions
- Stateless design
- Resistance to quantum adversaries

Protocol behavior prioritizes:
- Immediate rejection of invalid frames
- No undefined state transitions
- Clear separation of cryptographic backend and protocol logic

## Results Summary
- STUB handshake latency: ~0.4 ms
- REAL SPHINCS+ handshake latency: ~51 ms
- Variance remained low and stable
- No protocol crashes under invalid input

## Status
Stage143 is considered **stable for research and benchmarking purposes**.

Next planned stage:
- Stage144: Extended fuzz coverage and frame mutation taxonomy