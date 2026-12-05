// Interop check for arbor-tiles ML-DSA-44 cosignatures using filippo.io/torchwood.
//
//	go run . sign             prints a vkey and a cosigned checkpoint (seed 0x07 * 32)
//	go run . verify VKEY FILE verifies FILE (a signed note) with a torchwood verifier
package main

import (
	"bytes"
	"crypto/mldsa"
	"fmt"
	"os"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

const text = "example.com/log\n5\nr4KYGKIgcfUhdcWg/DyNbH5TS+0eRuUgPkGYb37ylvU=\n"

func main() {
	switch os.Args[1] {
	case "sign":
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{7}, 32))
		check(err)
		signer, err := torchwood.NewCosignatureSigner("witness.example/pq", key)
		check(err)
		verifier, err := torchwood.NewCosignatureVerifierFromKey("witness.example/pq", key.Public())
		check(err)
		signed, err := note.Sign(&note.Note{Text: text}, signer)
		check(err)
		fmt.Println(verifier.String())
		fmt.Print(string(signed))
	case "verify":
		v, err := torchwood.NewCosignatureVerifier(os.Args[2])
		check(err)
		msg, err := os.ReadFile(os.Args[3])
		check(err)
		n, err := note.Open(msg, note.VerifierList(v))
		check(err)
		fmt.Printf("OK: %d verified signature(s)\n", len(n.Sigs))
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
