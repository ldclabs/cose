// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mldsa_test

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ldclabs/cose/cose"
	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
	"github.com/ldclabs/cose/key/mldsa"
)

func TestMLDSAGenerateSignVerifyAndModes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		alg     int
		pubSize int
		sigSize int
	}{
		{"ML-DSA-44", iana.AlgorithmML_DSA_44, 1312, 2420},
		{"ML-DSA-65", iana.AlgorithmML_DSA_65, 1952, 3309},
		{"ML-DSA-87", iana.AlgorithmML_DSA_87, 2592, 4627},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := mldsa.GenerateKey(tc.alg)
			require.NoError(t, err)
			require.NoError(t, mldsa.CheckKey(priv))

			pubBytes, err := priv.AKPPub()
			require.NoError(t, err)
			assert.Len(t, pubBytes, tc.pubSize)

			pub, err := mldsa.ToPublicKey(priv)
			require.NoError(t, err)
			assert.False(t, pub.Has(iana.AKPKeyParameterPriv))

			// Registry integration (default hedged mode).
			signer, err := priv.Signer()
			require.NoError(t, err)
			verifier, err := pub.Verifier()
			require.NoError(t, err)

			// Hedged signing produces distinct valid signatures over the same message.
			payload := []byte("hello post-quantum COSE")
			sig1, err := signer.Sign(payload)
			require.NoError(t, err)
			sig2, err := signer.Sign(payload)
			require.NoError(t, err)
			assert.Len(t, sig1, tc.sigSize)
			assert.NotEqual(t, sig1, sig2)
			assert.NoError(t, verifier.Verify(payload, sig1))
			assert.NoError(t, verifier.Verify(payload, sig2))

			// Explicit deterministic signing produces identical valid signatures.
			detSigner, err := mldsa.NewDeterministicSigner(priv)
			require.NoError(t, err)
			det1, err := detSigner.Sign(payload)
			require.NoError(t, err)
			det2, err := detSigner.Sign(payload)
			require.NoError(t, err)
			assert.Equal(t, det1, det2)
			assert.NoError(t, verifier.Verify(payload, det1))

			// Concrete *mldsa.Signer methods.
			typedSigner, err := mldsa.NewSignerWithMode(priv, mldsa.SigningModeHedged)
			require.NoError(t, err)
			assert.Equal(t, mldsa.SigningModeHedged, typedSigner.SigningMode())
			det3, err := typedSigner.SignDeterministic(payload)
			require.NoError(t, err)
			assert.Equal(t, det1, det3)

			// COSE_Sign1 round-trip.
			msg := &cose.Sign1Message[[]byte]{Payload: payload}
			encoded, err := msg.SignAndEncode(signer, []byte("aad"))
			require.NoError(t, err)
			verified, err := cose.VerifySign1Message[[]byte](verifier, encoded, []byte("aad"))
			require.NoError(t, err)
			assert.Equal(t, payload, verified.Payload)
			assert.Error(t, verified.Verify(verifier, []byte("wrong-aad")))

			// COSE_Sign round-trip.
			signMsg := &cose.SignMessage[[]byte]{Payload: payload}
			encodedMulti, err := signMsg.SignAndEncode(key.Signers{detSigner}, nil)
			require.NoError(t, err)
			verifiedMulti, err := cose.VerifySignMessage[[]byte](key.Verifiers{verifier}, encodedMulti, nil)
			require.NoError(t, err)
			assert.Equal(t, payload, verifiedMulti.Payload)

			// KeyFromPrivate / KeyToPrivate / KeyFromPublic / KeyToPublic round-trips.
			rawPriv, err := mldsa.KeyToPrivate(priv)
			require.NoError(t, err)
			rebuiltPriv, err := mldsa.KeyFromPrivate(rawPriv)
			require.NoError(t, err)
			assert.Equal(t, priv.Bytesify(), rebuiltPriv.Bytesify())

			rawPub, err := mldsa.KeyToPublic(pub)
			require.NoError(t, err)
			rebuiltPub, err := mldsa.KeyFromPublic(rawPub)
			require.NoError(t, err)
			assert.Equal(t, pub.Bytesify(), rebuiltPub.Bytesify())
		})
	}

	// Default alg (0) uses ML-DSA-65.
	defKey, err := mldsa.GenerateKey(iana.AlgorithmReserved)
	require.NoError(t, err)
	assert.Equal(t, key.Alg(iana.AlgorithmML_DSA_65), defKey.Alg())
}

func TestMLDSAKeyHardening(t *testing.T) {
	priv, err := mldsa.GenerateKey(iana.AlgorithmML_DSA_44)
	require.NoError(t, err)

	// RFC 9964 §7.4: reject mismatched pub vs seed-derived public key.
	tampered := key.Key{}
	for k, v := range priv {
		tampered[k] = v
	}
	badPub := append([]byte(nil), priv[iana.AKPKeyParameterPub].([]byte)...)
	badPub[0] ^= 0xff
	tampered[iana.AKPKeyParameterPub] = badPub

	_, err = mldsa.KeyToPrivate(tampered)
	assert.ErrorContains(t, err, "does not match derived public key")
	_, err = mldsa.ToPublicKey(tampered)
	assert.ErrorContains(t, err, "does not match derived public key")
	_, err = mldsa.NewSigner(tampered)
	assert.ErrorContains(t, err, "does not match derived public key")

	// key_ops enforcement at construction and runtime.
	verifyOnlyPriv := key.Key{}
	for k, v := range priv {
		verifyOnlyPriv[k] = v
	}
	verifyOnlyPriv.SetOps(iana.KeyOperationVerify)
	restrictedSigner, err := mldsa.NewSigner(verifyOnlyPriv)
	assert.ErrorContains(t, err, `missing "sign":1`)
	assert.True(t, restrictedSigner == nil)
	restrictedSigner, err = mldsa.NewDeterministicSigner(verifyOnlyPriv)
	assert.Error(t, err)
	assert.True(t, restrictedSigner == nil)
	_, err = verifyOnlyPriv.Verifier()
	require.NoError(t, err)

	// Mutating key_ops after signer construction is caught on Sign.
	signer, err := mldsa.NewSigner(priv)
	require.NoError(t, err)
	priv.SetOps(iana.KeyOperationVerify)
	_, err = signer.Sign([]byte("data"))
	assert.ErrorContains(t, err, "invalid key_ops")
	priv.SetOps(iana.KeyOperationSign)
	_, err = priv.Verifier()
	assert.ErrorContains(t, err, `missing "verify":2`)

	// Public key with sign-only key_ops is rejected.
	pub, err := mldsa.ToPublicKey(priv)
	require.NoError(t, err)
	assert.Equal(t, key.Ops{iana.KeyOperationVerify}, pub.Ops())
	pub.SetOps(iana.KeyOperationSign)
	_, err = mldsa.NewVerifier(pub)
	assert.ErrorContains(t, err, `missing "verify":2`)

	// Invalid inputs.
	_, err = mldsa.GenerateKey(iana.AlgorithmES256)
	assert.ErrorContains(t, err, "unsupported algorithm")
	_, err = mldsa.KeyFromSeed(iana.AlgorithmML_DSA_44, []byte{1, 2, 3})
	assert.ErrorContains(t, err, "invalid seed size")
	_, err = mldsa.KeyFromPrivate(nil)
	assert.Error(t, err)
	_, err = mldsa.KeyFromPublic(nil)
	assert.Error(t, err)
	_, err = mldsa.NewSignerWithMode(priv, mldsa.SigningMode(99))
	assert.ErrorContains(t, err, "invalid signing mode")
	assert.ErrorContains(t, mldsa.CheckKey(nil), "nil key")

	// Redundant parameter rejected.
	extra := key.Key{}
	for k, v := range priv {
		extra[k] = v
	}
	extra[99] = "unexpected"
	assert.ErrorContains(t, mldsa.CheckKey(extra), "redundant parameter")
}

// Verify all three official RFC 9964 Appendix A.2 COSE_Sign1 ML-DSA test vectors.
func TestRFC9964AppendixA2Vectors(t *testing.T) {
	for _, tc := range rfc9964Vectors {
		t.Run(tc.name, func(t *testing.T) {
			var k key.Key
			require.NoError(t, key.UnmarshalCBOR(key.HexBytesify(tc.keyHex), &k))
			assert.Equal(t, iana.KeyTypeAKP, k.Kty())
			assert.Equal(t, key.Alg(tc.alg), k.Alg())

			// RFC 9964 Appendix A.2 uses the SHA-256 COSE Key Thumbprint as kid.
			tp, err := k.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, []byte(k.Kid()), tp)

			// Seed derives the exact official public key.
			derivedKey, err := mldsa.KeyFromSeed(tc.alg, key.HexBytesify(tc.privHex))
			require.NoError(t, err)
			derivedPub, err := derivedKey.AKPPub()
			require.NoError(t, err)
			assert.Equal(t, key.HexBytesify(tc.pubHex), derivedPub)

			// Verify official COSE_Sign1 message via public-only key and registry.
			pubOnly, err := mldsa.ToPublicKey(k)
			require.NoError(t, err)
			verifier, err := pubOnly.Verifier()
			require.NoError(t, err)

			verified, err := cose.VerifySign1Message[[]byte](verifier, key.HexBytesify(tc.sign1Hex), nil)
			require.NoError(t, err)
			assert.Equal(t, []byte("hello post quantum signatures"), verified.Payload)

			// Verify deterministic signing over official Sig_structure verifies cleanly.
			detSigner, err := mldsa.NewDeterministicSigner(k)
			require.NoError(t, err)
			tbs := key.HexBytesify(tc.tbsHex)
			sig, err := detSigner.Sign(tbs)
			require.NoError(t, err)
			assert.NoError(t, verifier.Verify(tbs, sig))

			// Tampered payload fails verification.
			tampered := bytes.Clone(key.HexBytesify(tc.sign1Hex))
			tampered[len(tampered)-1] ^= 0x01
			_, err = cose.VerifySign1Message[[]byte](verifier, tampered, nil)
			assert.Error(t, err)
		})
	}
}
