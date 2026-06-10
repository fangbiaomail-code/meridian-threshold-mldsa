package ring

import (
	"golang.org/x/crypto/sha3"
)

// Mat represents a κ × ℓ matrix of polynomials over R_q.
// For ML-DSA-44: κ=4, ℓ=4, so Mat is 4×4.
type Mat [K][L]Poly

// K and L are the module ranks for ML-DSA-44
const K = 4
const L = 4

// Derive generates matrix A from a seed ρ using SHAKE-128
// as specified in FIPS 204 Section 7.
func (m *Mat) Derive(rho *[32]byte) {
	// Write seed once, then read coefficients sequentially
	h := sha3.NewShake128()
	h.Write(rho[:])

	// Buffer for all coefficients (K*L*N coefficients, each 23 bits)
	for i := 0; i < K; i++ {
		for j := 0; j < L; j++ {
			var poly Poly
			for k := 0; k < N; k++ {
				// Read 3 bytes and convert to coefficient in [0, q-1]
				var buf [3]byte
				h.Read(buf[:])
				v := uint32(buf[0]) | (uint32(buf[1]) << 8) | (uint32(buf[2]) << 16)
				poly[k] = v % uint32(Q)
			}
			m[i][j] = poly
		}
	}
}

// MulVec computes w = A * y where A is this matrix and y is a vector of length L.
// A's rows are in NTT domain (as per ML-DSA convention).
func (m *Mat) MulVec(w *VecL, y *VecL) {
	// Convert y to NTT domain
	var yNTT VecL
	for i := 0; i < L; i++ {
		yNTT[i] = y[i]
		yNTT[i].NTT()
	}

	// For each row of A
	for i := 0; i < K; i++ {
		var sum Poly
		for j := 0; j < L; j++ {
			// Pointwise multiply A[i][j] * NTT(y_j)
			var prod Poly
			for k := 0; k < N; k++ {
				prod[k] = montReduce(uint64(m[i][j][k]) * uint64(yNTT[j][k]))
			}
			// Accumulate into sum
			for k := 0; k < N; k++ {
				s := sum[k] + prod[k]
				if s >= Q {
					s -= Q
				}
				sum[k] = s
			}
		}
		// Inverse NTT to get w_i
		w[i] = sum
		w[i].InvNTT()
	}
}

// NTTMat converts all polynomials in the matrix to NTT domain.
func (m *Mat) NTTMat() {
	for i := 0; i < K; i++ {
		for j := 0; j < L; j++ {
			m[i][j].NTT()
		}
	}
}

// VecK is a vector of K polynomials (for s2, t, etc.)
type VecK [K]Poly
