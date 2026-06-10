// Package params defines ML-DSA-44 parameter set and Meridian-specific parameters.
package params

const (
	// ML-DSA-44 parameters (FIPS 204)
	N  = 256          // Ring degree: x^N + 1
	Q  = 8380417      // Modulus: 2^23 - 2^13 + 1
	K  = 4            // Module rank (public key matrix rows)
	L  = 4            // Module rank (secret key dimension)
	Eta  = 2          // Key generation coefficient bound
	Tau  = 39         // Challenge polynomial Hamming weight
	Beta1 = 1 << 17   // Nonce coefficient bound (+/- 2^17 - 1)
	Beta2 = 1 << 19   // Signature coefficient bound (+/- 2^19)

	// ML-DSA-44 derived
	Gamma1 = 1 << 17  // Nonce sampling bound: +/- Gamma1 (same as Beta1 for Level 2)
	Gamma2 = (Q - 1) / 88 // HighBits Rounding constant

	// Primitive root for NTT (q = 8380417, primitive 512th root)
	// psi^512 = 1 mod q, psi = 7 is a primitive 512th root for this q
	Psi = 7

	// Meridian parameters
	DefaultClusterSize = 4 // Default cluster size m
	MaxParties         = 32
)

// Hyperball signing parameters
const (
	SigmaY = 60   // Standard deviation for hyperball nonce sampling
	HBound = 2800 // Hyperball ℓ₂ rejection bound (= β₂^(hb))
)

// MeridianParams holds the parameter set for a specific Meridian deployment.
type MeridianParams struct {
	N       int // Total parties
	T       int // Signing threshold
	K       int // Number of clusters
	M       int // Cluster size
	Tloc    int // Local threshold (within cluster)
	Tglob   int // Global threshold (across clusters)
	BetaLoc int // Coefficient bound for Shamir polynomial (short: 4-8)
}

// DefaultParams returns parameter sets for the three configurations.
// BetaLoc is the coefficient bound for short Shamir polynomial coefficients.
// With bound=4, each share coefficient is bounded by ~4×tloc.
func DefaultParams() map[string]MeridianParams {
	return map[string]MeridianParams{
		"(4,8)":    {N: 8, T: 4, K: 2, M: 4, Tloc: 2, Tglob: 2, BetaLoc: 2},
		"(8,16)":   {N: 16, T: 8, K: 4, M: 4, Tloc: 2, Tglob: 4, BetaLoc: 2},
		// (16,32): 8 clusters × 4 parties, t=16 needs all 8 clusters with 2 each
		"(16,32)":  {N: 32, T: 16, K: 8, M: 4, Tloc: 2, Tglob: 8, BetaLoc: 2},
	}
}
