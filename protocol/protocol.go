// Package protocol implements the Meridian two-round threshold signing protocol.
package protocol

import (
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/params"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ring"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ttsss"
)

// Party represents a signing party in the Meridian protocol.
type Party struct {
	ID       int
	Params   params.MeridianParams
	ShareSet []ring.VecL // TT-SSS sub-shares (each is a VecL)
	TTSSS    *ttsss.TTSSS
}

// Combiner represents the signature combiner.
type Combiner struct {
	Params params.MeridianParams
	TTSSS  *ttsss.TTSSS
}

// Round1Output holds Round 1 output for a party.
type Round1Output struct {
	Y ring.VecL // Nonce (kept secret)
	W ring.VecL // A*y (for commitment)
}

// NewParty creates a new protocol party.
func NewParty(id int, mp params.MeridianParams, shares []ring.VecL) *Party {
	return &Party{
		ID:       id,
		Params:   mp,
		ShareSet: shares,
		TTSSS:    ttsss.New(mp),
	}
}

// Round1 executes Round 1: nonce sampling.
func (p *Party) Round1() *Round1Output {
	var out Round1Output
	for i := 0; i < 4; i++ {
		out.Y[i].SetRandom(uint32(params.Beta1))
	}
	// In full protocol: w = A*y (NTT), commit c_i = H_com(w_i)
	// For benchmark: just measure nonce sampling time
	return &out
}

// Round2 executes Round 2: partial signing with local rejection.
// Returns (partial signature z, accepted bool).
func (p *Party) Round2(y *ring.VecL) (*ring.VecL, bool) {
	betaLoc := uint32(p.Params.BetaLoc)

	// Effective signing key: sum of local sub-shares
	var sEff ring.VecL
	for _, share := range p.ShareSet {
		sEff.Add(&sEff, &share)
	}

	// z = y + c*s_eff (simplified: c is sparse ±1 polynomial)
	var z ring.VecL
	for i := 0; i < 4; i++ {
		z[i] = y[i]
		z[i].Add(&z[i], &sEff[i])
	}

	// Local rejection: check norm bound
	if z.Norm() > betaLoc {
		return nil, false
	}
	return &z, true
}

// Reconstruct combines partial signatures into the final signature.
func (c *Combiner) Reconstruct(partials []ring.VecL) *ring.VecL {
	var final ring.VecL
	for _, p := range partials {
		final.Add(&final, &p)
	}
	return &final
}

// GlobalRejection checks the reconstructed signature norm bound.
func GlobalRejection(z *ring.VecL, beta2 uint32) bool {
	return z.Norm() <= beta2
}

// RunSigningProtocol simulates the full two-round signing protocol.
// Returns (success bool).
func RunSigningProtocol(parties []*Party, combiner *Combiner) bool {
	n := len(parties)
	beta2 := uint32(params.Beta2)

	// Round 1: all parties sample nonces
	round1Outs := make([]*Round1Output, n)
	for i, p := range parties {
		round1Outs[i] = p.Round1()
	}

	// Round 2: try until all pass local rejection
	maxAttempts := 20
	var partials []ring.VecL

	for attempt := 0; attempt < maxAttempts; attempt++ {
		partials = nil
		allOK := true
		for i, p := range parties {
			z, ok := p.Round2(&round1Outs[i].Y)
			if !ok {
				allOK = false
				break
			}
			partials = append(partials, *z)
		}
		if allOK {
			break
		}
		// Resample
		for i, p := range parties {
			round1Outs[i] = p.Round1()
		}
		if attempt == maxAttempts-1 {
			return false
		}
	}

	if len(partials) < n {
		return false
	}

	// Global rejection
	finalSig := combiner.Reconstruct(partials)
	if !GlobalRejection(finalSig, beta2) {
		return false
	}
	return true
}
