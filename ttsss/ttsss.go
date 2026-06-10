// Package ttsss implements Two-Tier Short Secret Sharing (TT-SSS).
// Top level: additive sharing (all clusters participate).
// Bottom level: (t_loc, m) degree-1 short Shamir.
package ttsss

import (
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/params"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ring"
)

type TTSSS struct {
	Params   params.MeridianParams
	Clusters [][]int
}

func New(mp params.MeridianParams) *TTSSS {
	k := mp.K
	m := mp.M
	clusters := make([][]int, k)
	for c := 0; c < k; c++ {
		start := c * m
		end := start + m
		if end > mp.N {
			end = mp.N
		}
		clusters[c] = make([]int, end-start)
		for i := range clusters[c] {
			clusters[c][i] = start + i
		}
	}
	return &TTSSS{Params: mp, Clusters: clusters}
}

func (t *TTSSS) Share(s *ring.VecL) [][]ring.VecL {
	mp := t.Params
	n := mp.N
	k := mp.K
	_ = mp.Tloc
	bound := int(mp.BetaLoc)

	// Top: additive sharing into k cluster master shares
	masters := make([]ring.VecL, k)
	var sum ring.VecL
	for j := 0; j < k-1; j++ {
		for i := 0; i < 4; i++ {
			masters[j][i].SetSmallRandom(bound)
		}
		sum.Add(&sum, &masters[j])
	}
	for i := 0; i < 4; i++ {
		masters[k-1][i].Sub(&s[i], &sum[i])
	}

	// Bottom: (t_loc, m) degree-1 Shamir per cluster
	shares := make([][]ring.VecL, n)
	for j := 0; j < k; j++ {
		cluster := t.Clusters[j]
		var a1 ring.VecL
		for i := 0; i < 4; i++ {
			a1[i].SetSmallRandom(bound)
		}
		for idx, pid := range cluster {
			x := uint32(idx + 1)
			var share ring.VecL
			for i := 0; i < 4; i++ {
				var term ring.Poly
				term.MulScalar(&a1[i], x)
				share[i].Add(&masters[j][i], &term)
			}
			shares[pid] = []ring.VecL{share}
		}
	}
	return shares
}

func LagrangeReconstruct(evals []ring.VecL, indices []int, deg int) *ring.VecL {
	if len(evals) < deg {
		return nil
	}
	var res ring.VecL
	q := uint64(ring.Q)
	for i, idx := range indices {
		xi := uint64(idx + 1)
		num := uint64(1)
		den := uint64(1)
		for j, jdx := range indices {
			if i == j {
				continue
			}
			xj := uint64(jdx + 1)
			num = (num * (q - xj)) % q
			den = (den * ((xi + q - xj) % q)) % q
		}
		inv := ModInv(uint32(den))
		lam := uint32((num * uint64(inv)) % q)
		for j := 0; j < 4; j++ {
			for k := 0; k < 256; k++ {
				v := (uint64(evals[i][j][k]) * uint64(lam)) % q
				res[j][k] = uint32((uint64(res[j][k]) + v) % q)
			}
		}
	}
	return &res
}

func ModInv(a uint32) uint32 {
	if a == 0 {
		return 0
	}
	r := uint64(1)
	b := uint64(a)
	e := uint64(ring.Q - 2)
	q := uint64(ring.Q)
	for e > 0 {
		if e&1 == 1 {
			r = (r * b) % q
		}
		b = (b * b) % q
		e >>= 1
	}
	return uint32(r)
}
