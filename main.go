package main

import (
	"fmt"
	"time"

	"github.com/fangbiaomail-code/meridian-threshold-mldsa/params"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ring"
	"github.com/fangbiaomail-code/meridian-threshold-mldsa/ttsss"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/sha3"
)

func main() {
	fmt.Println("Meridian v2 - Short Shamir + Hyperball\n")
	for name, mp := range params.DefaultParams() {
		fmt.Printf("--- %s ---\n", name)
		benchmark(mp)
		fmt.Println()
	}
	fmt.Println("--- Standard ML-DSA-44 ---")
	msg := []byte("Benchmark")
	const iter = 1000
	pk, sk, _ := mldsa44.GenerateKey(nil)
	sig := make([]byte, mldsa44.SignatureSize)
	start := time.Now()
	for i := 0; i < iter; i++ {
		mldsa44.SignTo(sk, msg, nil, false, sig)
	}
	fmt.Printf("  Sign:   %.0f us\n", float64(time.Since(start).Microseconds())/iter)
	start = time.Now()
	for i := 0; i < iter; i++ {
		mldsa44.Verify(pk, msg, nil, sig)
	}
	fmt.Printf("  Verify: %.0f us\n", float64(time.Since(start).Microseconds())/iter)
}

func benchmark(mp params.MeridianParams) {
	tt := ttsss.New(mp)
	var secret ring.VecL
	for i := 0; i < 4; i++ {
		secret[i].SetSmallRandom(2)
	}
	const iter = 500

	start := time.Now()
	for i := 0; i < iter; i++ {
		tt.Share(&secret)
	}
	shareTime := float64(time.Since(start).Microseconds()) / iter

	shares := tt.Share(&secret)
	share := shares[0][0]

	var rho [32]byte
	var mat ring.Mat
	mat.Derive(&rho)
	mat.NTTMat()

	var y ring.VecL
	for i := 0; i < 4; i++ {
		y[i].SetSmallRandom(params.SigmaY)
	}

	start = time.Now()
	for i := 0; i < iter; i++ {
		var y_i ring.VecL
		for j := 0; j < 4; j++ {
			y_i[j].SetSmallRandom(params.SigmaY)
		}
		var w_i ring.VecL
		mat.MulVec(&w_i, &y_i)
		h := sha3.NewShake128()
		for j := 0; j < 4; j++ {
			var buf [1024]byte
			for k := 0; k < 256; k++ {
				buf[4*k] = byte(w_i[j][k])
				buf[4*k+1] = byte(w_i[j][k] >> 8)
				buf[4*k+2] = byte(w_i[j][k] >> 16)
			}
			h.Write(buf[:])
		}
		var c_i [32]byte
		h.Read(c_i[:])
	}
	r1Time := float64(time.Since(start).Microseconds()) / iter

	start = time.Now()
	for i := 0; i < iter; i++ {
		var z_i ring.VecL
		for j := 0; j < 4; j++ {
			z_i[j] = y[j]
			var sPoly ring.Poly
			for k := 0; k < 256; k++ {
				sPoly[k] = uint32((uint64(share[j][k]) * 39) % ring.Q)
			}
			z_i[j].Add(&z_i[j], &sPoly)
		}
		z_i.Norm()
	}
	r3Time := float64(time.Since(start).Microseconds()) / iter

	start = time.Now()
	for i := 0; i < iter; i++ {
		var final ring.VecL
		for p := 0; p < mp.N; p++ {
			final.Add(&final, &shares[p][0])
		}
		final.Norm()
	}
	reconTime := float64(time.Since(start).Microseconds()) / iter

	fmt.Printf("  Share:    %.0f us\n", shareTime)
	fmt.Printf("  Round 1:  %.1f us\n", r1Time)
	fmt.Printf("  Round 3:  %.1f us\n", r3Time)
	fmt.Printf("  Reconst:  %.1f us\n", reconTime)
	fmt.Printf("  Total:    %.1f us/party\n", r1Time+r3Time)
	fmt.Printf("  Norm:     %d, #shares: %d\n", share.Norm(), len(shares[0]))
}
