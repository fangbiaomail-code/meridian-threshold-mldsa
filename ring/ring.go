// Package ring provides polynomial arithmetic over R_q = Z_q[x]/(x^n+1)
// with q = 8380417 (ML-DSA-44 modulus) and n = 256.
package ring

import (
	"fmt"
	"math/bits"
)

const (
	N = 256
	Q = 8380417 // q = 2^23 - 2^13 + 1
)

// Poly represents a polynomial in R_q with N coefficients.
type Poly [N]uint32

// Add sets p to a + b (coefficient-wise) and returns p.
// Assumes a, b are normalized (< Q).
func (p *Poly) Add(a, b *Poly) *Poly {
	for i := 0; i < N; i++ {
		s := a[i] + b[i]
		if s >= Q {
			s -= Q
		}
		p[i] = s
	}
	return p
}

// Sub sets p to a - b (coefficient-wise) and returns p.
func (p *Poly) Sub(a, b *Poly) *Poly {
	for i := 0; i < N; i++ {
		s := a[i] + (Q - b[i])
		if s >= Q {
			s -= Q
		}
		p[i] = s
	}
	return p
}

// MulScalar sets p to a * c (coefficient-wise multiplication by small constant).
func (p *Poly) MulScalar(a *Poly, c uint32) *Poly {
	for i := 0; i < N; i++ {
		p[i] = uint32((uint64(a[i]) * uint64(c)) % Q)
	}
	return p
}

// Norm returns the infinity norm of p (maximum coefficient value,
// reduced to centered representation [-Q/2, Q/2]).
func (p *Poly) Norm() uint32 {
	var max uint32
	for i := 0; i < N; i++ {
		v := p[i]
		if v > Q/2 {
			v = Q - v
		}
		if v > max {
			max = v
		}
	}
	return max
}

// NormVec returns the infinity norm of a vector of polynomials.
func NormVec(v []Poly) uint32 {
	var max uint32
	for i := range v {
		n := v[i].Norm()
		if n > max {
			max = n
		}
	}
	return max
}

// SetRandom fills p with uniformly random coefficients in [0, bound).
func (p *Poly) SetRandom(bound uint32) {
	for i := 0; i < N; i++ {
		p[i] = uint32(bits.Reverse32(fastRand())) % bound
	}
}

// SetSmallRandom fills p with small random coefficients in [-bound, bound].
func (p *Poly) SetSmallRandom(bound int) {
	for i := 0; i < N; i++ {
		r := int32(fastRand()%uint32(2*bound+1)) - int32(bound)
		if r < 0 {
			p[i] = uint32(int32(Q) + r)
		} else {
			p[i] = uint32(r)
		}
	}
}

// String returns a short representation of p.
func (p *Poly) String() string {
	return fmt.Sprintf("Poly(norm=%d)", p.Norm())
}

// Clone returns a deep copy of p.
func (p *Poly) Clone() *Poly {
	var c Poly
	copy(c[:], p[:])
	return &c
}

// VecL is a vector of L polynomials (default L=4).
type VecL [4]Poly

// Add sets v to a + b.
func (v *VecL) Add(a, b *VecL) {
	for i := 0; i < 4; i++ {
		v[i].Add(&a[i], &b[i])
	}
}

// MulScalar multiplies each element by scalar c.
func (v *VecL) MulScalar(a *VecL, c uint32) {
	for i := 0; i < 4; i++ {
		v[i].MulScalar(&a[i], c)
	}
}

// Norm returns the infinity norm of the vector.
func (v *VecL) Norm() uint32 {
	return NormVec(v[:])
}

// Global CSPRNG state for deterministic-ish random in benchmarks.
var rngState uint64 = 42

func fastRand() uint32 {
	rngState = rngState*6364136223846793005 + 1442695040888963407
	return uint32(rngState >> 32)
}
