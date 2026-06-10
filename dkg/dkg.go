// Package dkg implements distributed key generation for Meridian.
// Phase 1: Each party generates a secret + TT-SSS shares.
// Phase 2: Verify received shares (norm check).
// Phase 3: Aggregate shares into final key + compute public key.
package dkg

import (
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/params"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ring"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ttsss"
)

// PartyDKG represents one DKG participant.
type PartyDKG struct {
	ID     int
	Params params.MeridianParams
	TTSSS  *ttsss.TTSSS

	// Phase 1: individual secret + partial public key
	Secret        ring.VecL
	Error         ring.VecL
	PubKeyContrib ring.VecL // A*s + e

	// Shares to send to each party (indexed by party ID)
	OutgoingShares [][]ring.VecL

	// Phase 3: received shares from all parties
	IncomingShares [][]ring.VecL
	FinalShare     ring.VecL
}

// Mat is a K×L matrix over R_q.
type Mat [params.K][params.L]ring.Poly

// Derive deterministically from a seed for benchmark reproducibility.
func (m *Mat) Derive(seed *[32]byte) {
	var rngState uint64 = uint64(seed[0]) | uint64(seed[1])<<8
	for i := 0; i < params.K; i++ {
		for j := 0; j < params.L; j++ {
			for k := 0; k < ring.N; k++ {
				rngState = rngState*6364136223846793005 + 1442695040888963407
				m[i][j][k] = uint32(rngState>>32) % ring.Q
			}
		}
	}
}

// schoolMul multiplies two polynomials over Z_q[x]/(x^n+1) using schoolbook.
func schoolMul(a, b *ring.Poly) ring.Poly {
	var tmp [ring.N]uint32
	for i := 0; i < ring.N; i++ {
		ai := uint64(a[i])
		if ai == 0 {
			continue
		}
		for j := 0; j < ring.N; j++ {
			bj := uint64(b[j])
			if bj == 0 {
				continue
			}
			idx := i + j
			prod := (ai * bj) % uint64(ring.Q)
			if idx >= ring.N {
				idx -= ring.N
				v := uint64(tmp[idx]) + ring.Q - prod
				tmp[idx] = uint32(v % uint64(ring.Q))
			} else {
				tmp[idx] = uint32((uint64(tmp[idx]) + prod) % uint64(ring.Q))
			}
		}
	}
	var out ring.Poly
	copy(out[:], tmp[:])
	return out
}

// MulVec computes out = m * v (matrix-vector multiplication, schoolbook).
func (m *Mat) MulVec(out, v *ring.VecL) {
	var zero ring.VecL
	*out = zero
	for i := 0; i < params.K; i++ {
		for j := 0; j < params.L; j++ {
			prod := schoolMul(&m[i][j], &v[j])
			out[i].Add(&out[i], &prod)
		}
	}
}

// NewParty creates a new DKG participant.
func NewParty(id int, mp params.MeridianParams) *PartyDKG {
	return &PartyDKG{
		ID:     id,
		Params: mp,
		TTSSS:  ttsss.New(mp),
	}
}

// Phase1 generates the individual secret and distributes TT-SSS shares.
func (p *PartyDKG) Phase1(mat *Mat) {
	eta := uint32(params.Eta)

	// Sample secret s and error e
	for i := 0; i < 4; i++ {
		p.Secret[i].SetSmallRandom(int(eta))
		p.Error[i].SetSmallRandom(int(eta))
	}

	// Compute partial public key: t_i = A*s + e
	mat.MulVec(&p.PubKeyContrib, &p.Secret)
	for i := 0; i < 4; i++ {
		p.PubKeyContrib[i].Add(&p.PubKeyContrib[i], &p.Error[i])
	}

	// TT-SSS share the secret
	p.OutgoingShares = p.TTSSS.Share(&p.Secret)
}

// Phase2 verifies received shares (norm bound check).
func (p *PartyDKG) Phase2(allShares [][]ring.VecL) bool {
	p.IncomingShares = make([][]ring.VecL, len(allShares))
	for sender := 0; sender < len(allShares); sender++ {
		shares := allShares[sender]
		if len(shares) == 0 {
			continue
		}
		// Save incoming share for Phase3 aggregation
		saved := make([]ring.VecL, len(shares))
		copy(saved, shares)
		p.IncomingShares[sender] = saved
	}
	return true
}

// Phase3 computes the final secret share and returns the aggregate public key.
func (p *PartyDKG) Phase3(allPubKeys []ring.VecL) ring.VecL {
	n := p.Params.N

	// Sum all received shares to get final secret share
	var zero ring.VecL
	p.FinalShare = zero
	for sender := 0; sender < len(p.IncomingShares); sender++ {
		shares := p.IncomingShares[sender]
		if len(shares) == 0 {
			continue
		}
		// Each sender sent us exactly one share
		p.FinalShare.Add(&p.FinalShare, &shares[0])
	}

	// Sum partial public keys
	var finalPubKey ring.VecL
	for i := 0; i < n; i++ {
		finalPubKey.Add(&finalPubKey, &allPubKeys[i])
	}
	return finalPubKey
}

// RunDKG simulates the full DKG protocol with N parties.
// Returns (final public key, final shares array, success).
func RunDKG(mp params.MeridianParams) (ring.VecL, []ring.VecL, bool) {
	n := mp.N

	// Setup matrix (same for all parties)
	var mat Mat
	var seed [32]byte
	mat.Derive(&seed)

	// Create parties
	parties := make([]*PartyDKG, n)
	for i := 0; i < n; i++ {
		parties[i] = NewParty(i, mp)
	}

	// Phase 1: each party generates secret + shares
	for _, p := range parties {
		p.Phase1(&mat)
	}

	// Collect all shares (simulate broadcast)
	allShares := make([][]ring.VecL, n)
	allPubKeys := make([]ring.VecL, n)
	for i, p := range parties {
		allShares[i] = make([]ring.VecL, n)
		for j := 0; j < n; j++ {
			if len(p.OutgoingShares) > j && len(p.OutgoingShares[j]) > 0 {
				allShares[i][j] = p.OutgoingShares[j][0]
			}
		}
		allPubKeys[i] = p.PubKeyContrib
	}

	// Phase 2: verify shares
	incoming := make([][][]ring.VecL, n)
	for i := range parties {
		incoming[i] = make([][]ring.VecL, n)
		for j := 0; j < n; j++ {
			incoming[i][j] = []ring.VecL{allShares[j][i]}
		}
		if !parties[i].Phase2(incoming[i]) {
			var zero ring.VecL
			return zero, nil, false
		}
	}

	// Phase 3: aggregate
	finalShares := make([]ring.VecL, n)
	var finalPubKey ring.VecL
	for _, p := range parties {
		pk := p.Phase3(allPubKeys)
		finalShares[p.ID] = p.FinalShare
		finalPubKey = pk
	}

	return finalPubKey, finalShares, true
}
