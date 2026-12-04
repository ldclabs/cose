// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"crypto"
	_ "crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ldclabs/cose/cose"
	"github.com/ldclabs/cose/cwt"
	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key/mldsa"
)

func main() {
	// Generate an RFC 9964 AKP ML-DSA-65 key pair and use its RFC 9679 SHA-256
	// COSE Key Thumbprint as kid.
	priv, err := mldsa.GenerateKey(iana.AlgorithmML_DSA_65)
	check(err)
	thumbprint, err := priv.Thumbprint(crypto.SHA256)
	check(err)
	priv.SetKid(thumbprint)

	// Default signer uses FIPS 204 hedged signing.
	signer, err := priv.Signer()
	check(err)

	// Publish only the public AKP key to verifiers.
	pub, err := mldsa.ToPublicKey(priv)
	check(err)
	verifier, err := pub.Verifier()
	check(err)

	claims := cwt.Claims{
		Issuer:     "ldc:pq-ca",
		Subject:    "agent:ml-dsa",
		Audience:   "agent:runtime",
		Expiration: uint64(time.Now().Add(5 * time.Minute).Unix()),
		CWTID:      []byte{1, 2, 3, 4},
	}

	msg := cose.Sign1Message[cwt.Claims]{Payload: claims}
	encoded, err := msg.SignAndEncode(signer, []byte("example-aad"))
	check(err)

	verified, err := cose.VerifySign1Message[cwt.Claims](verifier, encoded, []byte("example-aad"))
	check(err)

	validator, err := cwt.NewValidator(&cwt.ValidatorOpts{
		ExpectedIssuer:   "ldc:pq-ca",
		ExpectedAudience: "agent:runtime",
		ClockSkew:        time.Minute,
	})
	check(err)
	check(validator.Validate(&verified.Payload))

	// Explicit deterministic signing is also available when needed.
	detSigner, err := mldsa.NewDeterministicSigner(priv)
	check(err)
	sigA, err := detSigner.Sign([]byte("deterministic payload"))
	check(err)
	sigB, err := detSigner.Sign([]byte("deterministic payload"))
	check(err)
	if string(sigA) != string(sigB) {
		panic("expected deterministic signatures to match")
	}

	fmt.Printf("COSE_Sign1 ML-DSA-65 CWT verified (kid=%s..., %d bytes)\n",
		hex.EncodeToString(thumbprint[:8]), len(encoded))
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
