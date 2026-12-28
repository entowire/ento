// sig verifies [{Msg, Pk, Sig}] (hex) from stdin, or with argument "sign" signs [{Msg, Seed}]: pure ML-DSA-65 with context "ento", and Ed25519.
package main

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func un(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	var in []struct{ Msg, Pk, Sig, Seed string }
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		panic(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "sign" {
		out := []map[string]string{}
		for _, j := range in {
			var xi [32]byte
			a, err := hkdf.Key(sha512.New384, un(j.Seed), nil, "ento mldsa", 32)
			b, err2 := hkdf.Key(sha512.New384, un(j.Seed), nil, "ento ed25519", 32)
			if err != nil || err2 != nil {
				panic("hkdf")
			}
			copy(xi[:], a)
			pk, sk := mldsa65.NewKeyFromSeed(&xi)
			ed := ed25519.NewKeyFromSeed(b)
			s := make([]byte, mldsa65.SignatureSize)
			if err := mldsa65.SignTo(sk, un(j.Msg), []byte("ento"), false, s); err != nil {
				panic(err)
			}
			out = append(out, map[string]string{"pk": hex.EncodeToString(append(pk.Bytes(), ed.Public().(ed25519.PublicKey)...)),
				"sig": hex.EncodeToString(append(s, ed25519.Sign(ed, un(j.Msg))...))})
		}
		json.NewEncoder(os.Stdout).Encode(out)
		return
	}
	for i, j := range in {
		m, pk, s := un(j.Msg), un(j.Pk), un(j.Sig)
		var k mldsa65.PublicKey
		a := k.UnmarshalBinary(pk[:1952]) == nil && mldsa65.Verify(&k, m, []byte("ento"), s[:3309])
		fmt.Println(i, "mldsa", a, "ed25519", ed25519.Verify(pk[1952:], m, s[3309:]))
	}
}
