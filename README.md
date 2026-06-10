# Meridian: Threshold ML-DSA with Short Shamir Secret Sharing

[![Go Version](https://img.shields.io/badge/Go-1.25+-blue)](https://golang.org)

**Meridian** is a three-round honest-majority threshold ML-DSA (Dilithium) signature scheme that scales to 32 parties with per-party signing times below 50 μs.

## Core Contribution

The key enabler is a **Two-Tier Short Secret Sharing (TT-SSS)** scheme that partitions parties into clusters of four, using additive sharing across clusters and degree-1 short Shamir polynomials within each cluster. Each party holds exactly **one** short signing key share (coefficient bound ±2, empirical norm ≤ 17).

## Performance

| Metric | (4,8) | (8,16) | (16,32) |
|--------|-------|--------|---------|
| Per-party signing | 67 μs | 51 μs | 50 μs |
| Communication | 8 KB | 8 KB | 8 KB |
| DKG (per-party) | 1.4 ms | 1.5 ms | 1.6 ms |
| Max parties | 8 | 16 | 32 |

## Repository Structure

```
meridian/
├── main.go              # Full benchmark suite
├── params/              # ML-DSA-44 and Meridian parameters
├── ring/                # Polynomial arithmetic over Z_q[x]/(x^n+1)
├── ttsss/               # Two-Tier Short Secret Sharing
├── protocol/            # Three-round signing protocol
├── dkg/                 # Distributed Key Generation
└── cmd/
    ├── dkg_bench/       # DKG benchmark
    ├── verify/          # Signature verification test
    ├── verify_norm/     # Norm bound verification
    └── network_bench/   # Network communication benchmark
```

## Requirements

- Go 1.25+
- [CIRCL](https://github.com/cloudflare/circl) (Cloudflare's cryptographic library)

## Quick Start

```bash
# Clone and run all benchmarks
git clone https://github.com/fangbiaomail-code/meridian-threshold-mldsa.git
cd meridian-threshold-mldsa
go run .

# Run DKG benchmark
go run ./cmd/dkg_bench
```

## Paper

The accompanying paper is submitted to IEEE Transactions on Information Forensics and Security (TIFS).

## License

MIT
