// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
	cosehmac "github.com/ldclabs/cose/key/hmac"
	"github.com/ldclabs/cose/key/mldsa"
)

func TestHashEnvelopeValidationAndApplication(t *testing.T) {
	// All 12 IANA COSE hash / XOF algorithms are recognized.
	for _, alg := range []int{
		iana.AlgorithmSHA_1,
		iana.AlgorithmSHA_256_64,
		iana.AlgorithmSHA_256,
		iana.AlgorithmSHA_512_256,
		iana.AlgorithmSHAKE128,
		iana.AlgorithmSHA_384,
		iana.AlgorithmSHA_512,
		iana.AlgorithmSHAKE256,
		iana.AlgorithmTurboSHAKE128,
		iana.AlgorithmTurboSHAKE256,
		iana.AlgorithmKT128,
		iana.AlgorithmKT256,
	} {
		assert.True(t, IsRecognizedHashAlg(alg), "alg %d", alg)
		env, err := NewHashEnvelope(alg)
		require.NoError(t, err)
		assert.Equal(t, alg, env.PayloadHashAlg)
	}

	// Non-hash algorithms are rejected.
	for _, bad := range []int{
		iana.AlgorithmReserved,
		iana.AlgorithmES256,
		iana.AlgorithmML_DSA_65,
		iana.AlgorithmA128GCM,
		99999,
	} {
		assert.False(t, IsRecognizedHashAlg(bad))
		_, err := NewHashEnvelope(bad)
		assert.ErrorContains(t, err, "unrecognized COSE hash algorithm")
	}

	// Preimage content types: uint16 CoAP Content-Format and RFC 9110 media-type strings.
	env, err := NewHashEnvelope(iana.AlgorithmSHA_256)
	require.NoError(t, err)
	_, err = env.WithPreimageContentType(60)
	require.NoError(t, err)
	assert.Equal(t, 60, env.PreimageContentType)
	_, err = env.WithPreimageContentType("application/cbor")
	require.NoError(t, err)
	_, err = env.WithPreimageContentType("text/plain; charset=utf-8")
	require.NoError(t, err)
	_, err = env.WithPayloadLocation("https://example.com/artifact.bin")
	require.NoError(t, err)

	for _, badCT := range []any{-1, 65536, "", " application/cbor", "application/cbor ", "not-a-media-type", "a/", "/b", []byte("x")} {
		_, err := env.WithPreimageContentType(badCT)
		assert.Error(t, err, "expected error for %#v", badCT)
	}
	_, err = env.WithPayloadLocation("")
	assert.ErrorContains(t, err, "must not be empty")

	// Atomic replacement clears omitted optional fields and refuses to clear crit labels.
	prot := Headers{
		iana.HeaderParameterAlg:  iana.AlgorithmML_DSA_65,
		iana.HeaderParameterCrit: []any{iana.HeaderParameterPayloadHashAlg, iana.HeaderParameterPayloadLocation},
	}
	unprot := Headers{}
	require.NoError(t, env.ApplyToProtected(prot, unprot))
	assert.Equal(t, iana.AlgorithmSHA_256, prot[iana.HeaderParameterPayloadHashAlg])
	assert.Equal(t, "text/plain; charset=utf-8", prot[iana.HeaderParameterPreimageContentType])
	assert.Equal(t, "https://example.com/artifact.bin", prot[iana.HeaderParameterPayloadLocation])

	// Replacement without PayloadLocation fails because 260 is listed in crit, leaving prot unchanged.
	minimal, err := NewHashEnvelope(iana.AlgorithmSHA_384)
	require.NoError(t, err)
	assert.ErrorContains(t, minimal.ApplyToProtected(prot, unprot), "cannot omit payload location (260)")
	assert.Equal(t, iana.AlgorithmSHA_256, prot[iana.HeaderParameterPayloadHashAlg])
	assert.Equal(t, "text/plain; charset=utf-8", prot[iana.HeaderParameterPreimageContentType])

	// Without 260 in crit, replacement clears omitted optional fields cleanly.
	delete(prot, iana.HeaderParameterCrit)
	require.NoError(t, minimal.ApplyToProtected(prot, unprot))
	assert.Equal(t, iana.AlgorithmSHA_384, prot[iana.HeaderParameterPayloadHashAlg])
	assert.False(t, prot.Has(iana.HeaderParameterPreimageContentType))
	assert.False(t, prot.Has(iana.HeaderParameterPayloadLocation))

	// Reject content type (3) in either bucket (RFC 9995 §3.1).
	assert.ErrorContains(t, minimal.ApplyToProtected(Headers{iana.HeaderParameterContentType: 0}, Headers{}), "content type (3)")
	assert.ErrorContains(t, minimal.ApplyToProtected(Headers{}, Headers{iana.HeaderParameterContentType: "text/plain"}), "content type (3)")

	// Reject 258/259/260 in unprotected bucket.
	assert.ErrorContains(t, minimal.ApplyToProtected(Headers{}, Headers{iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256}), "MUST be protected")
	_, err = HashEnvelopeFromHeaders(Headers{}, Headers{iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256})
	assert.ErrorContains(t, err, "MUST be protected")
	_, err = HashEnvelopeFromHeaders(Headers{iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256}, Headers{iana.HeaderParameterPreimageContentType: 0})
	assert.ErrorContains(t, err, "MUST be protected")
	_, err = HashEnvelopeFromHeaders(Headers{iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256}, Headers{iana.HeaderParameterPayloadLocation: "https://x"})
	assert.ErrorContains(t, err, "MUST be protected")

	// Labels 258..=260 are NOT auto-understood by CheckCriticalHeaders (fail-closed).
	critProt := Headers{
		iana.HeaderParameterCrit:           []any{iana.HeaderParameterPayloadHashAlg},
		iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256,
	}
	assert.ErrorContains(t, CheckCriticalHeaders(critProt), "unsupported critical header")
	assert.NoError(t, CheckCriticalHeaders(critProt, iana.HeaderParameterPayloadHashAlg))
}

func TestHashEnvelopeAcrossMessageTypes(t *testing.T) {
	priv, err := mldsa.GenerateKey(iana.AlgorithmML_DSA_44)
	require.NoError(t, err)
	signer, err := priv.Signer()
	require.NoError(t, err)
	pub, err := mldsa.ToPublicKey(priv)
	require.NoError(t, err)
	verifier, err := pub.Verifier()
	require.NoError(t, err)

	macKey, err := cosehmac.GenerateKey(iana.AlgorithmHMAC_256_256)
	require.NoError(t, err)
	macer, err := macKey.MACer()
	require.NoError(t, err)

	preimage := []byte("large binary artifact to hash before signing")
	digest := sha256.Sum256(preimage)

	env, err := NewHashEnvelope(iana.AlgorithmSHA_256)
	require.NoError(t, err)
	_, err = env.WithPreimageContentType("application/octet-stream")
	require.NoError(t, err)
	_, err = env.WithPayloadLocation("https://example.com/artifacts/1")
	require.NoError(t, err)

	t.Run("Sign1Message", func(t *testing.T) {
		msg := &Sign1Message[[]byte]{
			Protected:   Headers{iana.HeaderParameterAlg: iana.AlgorithmML_DSA_44},
			Unprotected: Headers{iana.HeaderParameterKid: pub.Kid()},
			Payload:     digest[:],
		}
		require.NoError(t, env.ApplyToProtected(msg.Protected, msg.Unprotected))
		wire, err := msg.SignAndEncode(signer, nil)
		require.NoError(t, err)

		verified, err := VerifySign1Message[[]byte](verifier, wire, nil)
		require.NoError(t, err)
		gotEnv, err := verified.HashEnvelope()
		require.NoError(t, err)
		assert.Equal(t, env, gotEnv)
		assert.Equal(t, digest[:], verified.Payload)
	})

	t.Run("SignMessage", func(t *testing.T) {
		msg := &SignMessage[[]byte]{
			Protected:   Headers{},
			Unprotected: Headers{},
			Payload:     digest[:],
		}
		require.NoError(t, env.ApplyToProtected(msg.Protected, msg.Unprotected))
		wire, err := msg.SignAndEncode(key.Signers{signer}, nil)
		require.NoError(t, err)

		verified, err := VerifySignMessage[[]byte](key.Verifiers{verifier}, wire, nil)
		require.NoError(t, err)
		gotEnv, err := verified.HashEnvelope()
		require.NoError(t, err)
		assert.Equal(t, env, gotEnv)
	})

	t.Run("Mac0Message", func(t *testing.T) {
		msg := &Mac0Message[[]byte]{
			Protected:   Headers{iana.HeaderParameterAlg: iana.AlgorithmHMAC_256_256},
			Unprotected: Headers{},
			Payload:     digest[:],
		}
		require.NoError(t, env.ApplyToProtected(msg.Protected, msg.Unprotected))
		wire, err := msg.ComputeAndEncode(macer, nil)
		require.NoError(t, err)

		verified, err := VerifyMac0Message[[]byte](macer, wire, nil)
		require.NoError(t, err)
		gotEnv, err := verified.HashEnvelope()
		require.NoError(t, err)
		assert.Equal(t, env, gotEnv)
	})

	t.Run("MacMessage", func(t *testing.T) {
		msg := &MacMessage[[]byte]{
			Protected:   Headers{iana.HeaderParameterAlg: iana.AlgorithmHMAC_256_256},
			Unprotected: Headers{},
			Payload:     digest[:],
		}
		require.NoError(t, env.ApplyToProtected(msg.Protected, msg.Unprotected))
		require.NoError(t, msg.AddRecipient(&Recipient{
			Unprotected: Headers{iana.HeaderParameterAlg: iana.AlgorithmDirect},
		}))
		wire, err := msg.ComputeAndEncode(macer, nil)
		require.NoError(t, err)

		verified, err := VerifyMacMessage[[]byte](macer, wire, nil)
		require.NoError(t, err)
		gotEnv, err := verified.HashEnvelope()
		require.NoError(t, err)
		assert.Equal(t, env, gotEnv)
	})
}
