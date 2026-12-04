// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
	"github.com/ldclabs/cose/key/aesgcm"
	"github.com/ldclabs/cose/key/ecdsa"
	"github.com/ldclabs/cose/key/ed25519"
	cosehmac "github.com/ldclabs/cose/key/hmac"
)

type delayedPayload struct {
	Value string
}

var delayedPayloadDecodes int

func (p delayedPayload) MarshalCBOR() ([]byte, error) {
	return key.MarshalCBOR(p.Value)
}

func (p *delayedPayload) UnmarshalCBOR(data []byte) error {
	delayedPayloadDecodes++
	return key.UnmarshalCBOR(data, &p.Value)
}

func TestTypedPayloadDecodesOnlyAfterAuthentication(t *testing.T) {
	t.Run("Sign1Message", func(t *testing.T) {
		signer, verifier := sign1TestKeys(t)
		data, err := (&Sign1Message[delayedPayload]{
			Payload: delayedPayload{Value: "authenticated"},
		}).SignAndEncode(signer, nil)
		require.NoError(t, err)

		delayedPayloadDecodes = 0
		var msg Sign1Message[delayedPayload]
		require.NoError(t, msg.UnmarshalCBOR(data))
		assert.Zero(t, delayedPayloadDecodes)
		assert.Error(t, msg.Verify(verifier, []byte("wrong external data")))
		assert.Zero(t, delayedPayloadDecodes)
		require.NoError(t, msg.Verify(verifier, nil))
		assert.Equal(t, 1, delayedPayloadDecodes)
		assert.Equal(t, "authenticated", msg.Payload.Value)
	})

	t.Run("SignMessage", func(t *testing.T) {
		signer, verifier := sign1TestKeys(t)
		data, err := (&SignMessage[delayedPayload]{
			Payload: delayedPayload{Value: "authenticated"},
		}).SignAndEncode(key.Signers{signer}, nil)
		require.NoError(t, err)

		delayedPayloadDecodes = 0
		var msg SignMessage[delayedPayload]
		require.NoError(t, msg.UnmarshalCBOR(data))
		assert.Zero(t, delayedPayloadDecodes)
		assert.Error(t, msg.Verify(key.Verifiers{verifier}, []byte("wrong external data")))
		assert.Zero(t, delayedPayloadDecodes)
		require.NoError(t, msg.Verify(key.Verifiers{verifier}, nil))
		assert.Equal(t, 1, delayedPayloadDecodes)
		assert.Equal(t, "authenticated", msg.Payload.Value)
	})

	t.Run("Mac0Message", func(t *testing.T) {
		macer := macTestKey(t)
		data, err := (&Mac0Message[delayedPayload]{
			Payload: delayedPayload{Value: "authenticated"},
		}).ComputeAndEncode(macer, nil)
		require.NoError(t, err)

		delayedPayloadDecodes = 0
		var msg Mac0Message[delayedPayload]
		require.NoError(t, msg.UnmarshalCBOR(data))
		assert.Zero(t, delayedPayloadDecodes)
		assert.Error(t, msg.Verify(macer, []byte("wrong external data")))
		assert.Zero(t, delayedPayloadDecodes)
		require.NoError(t, msg.Verify(macer, nil))
		assert.Equal(t, 1, delayedPayloadDecodes)
		assert.Equal(t, "authenticated", msg.Payload.Value)
	})

	t.Run("MacMessage", func(t *testing.T) {
		macer := macTestKey(t)
		msg := &MacMessage[delayedPayload]{
			Payload: delayedPayload{Value: "authenticated"},
		}
		require.NoError(t, msg.AddRecipient(&Recipient{}))
		data, err := msg.ComputeAndEncode(macer, nil)
		require.NoError(t, err)

		delayedPayloadDecodes = 0
		var decoded MacMessage[delayedPayload]
		require.NoError(t, decoded.UnmarshalCBOR(data))
		assert.Zero(t, delayedPayloadDecodes)
		assert.Error(t, decoded.Verify(macer, []byte("wrong external data")))
		assert.Zero(t, delayedPayloadDecodes)
		require.NoError(t, decoded.Verify(macer, nil))
		assert.Equal(t, 1, delayedPayloadDecodes)
		assert.Equal(t, "authenticated", decoded.Payload.Value)
	})
}

func TestEncryptAutoIVRefreshesOnRepeatedEncrypt(t *testing.T) {
	k, err := aesgcm.GenerateKey(iana.AlgorithmA128GCM)
	require.NoError(t, err)
	encryptor, err := k.Encryptor()
	require.NoError(t, err)

	msg := &Encrypt0Message[[]byte]{Payload: []byte("same plaintext")}
	require.NoError(t, msg.Encrypt(encryptor, nil))
	firstIV := append([]byte(nil), msg.Unprotected[iana.HeaderParameterIV].([]byte)...)
	firstCiphertext := append([]byte(nil), msg.mm.Ciphertext...)

	require.NoError(t, msg.Encrypt(encryptor, nil))
	secondIV := msg.Unprotected[iana.HeaderParameterIV].([]byte)

	assert.NotEqual(t, firstIV, secondIV)
	assert.NotEqual(t, firstCiphertext, msg.mm.Ciphertext)
}

func TestCritNullDoesNotPanic(t *testing.T) {
	protected := key.MustMarshalCBOR(map[any]any{
		iana.HeaderParameterCrit: []any{nil},
	})
	data := key.MustMarshalCBOR([]any{
		protected,
		Headers{},
		[]byte("payload"),
		[]byte("signature"),
	})

	var msg Sign1Message[[]byte]
	require.NotPanics(t, func() {
		assert.Error(t, msg.UnmarshalCBOR(data))
	})
}

func sign1TestKeys(t *testing.T) (key.Signer, key.Verifier) {
	t.Helper()

	k, err := ed25519.GenerateKey()
	require.NoError(t, err)
	signer, err := k.Signer()
	require.NoError(t, err)
	verifier, err := k.Verifier()
	require.NoError(t, err)
	return signer, verifier
}

func macTestKey(t *testing.T) key.MACer {
	t.Helper()

	k, err := cosehmac.GenerateKey(iana.AlgorithmHMAC_256_64)
	require.NoError(t, err)
	macer, err := k.MACer()
	require.NoError(t, err)
	return macer
}

func TestVerifyRejectsUnprotectedAlgMismatch(t *testing.T) {
	signer, verifier := sign1TestKeys(t)
	msg := &Sign1Message[[]byte]{
		Unprotected: Headers{iana.HeaderParameterAlg: iana.AlgorithmEdDSA},
		Payload:     []byte("unprotected-alg"),
	}
	data, err := msg.SignAndEncode(signer, nil)
	require.NoError(t, err)

	var decoded Sign1Message[[]byte]
	require.NoError(t, decoded.UnmarshalCBOR(data))
	require.NoError(t, decoded.Verify(verifier, nil))
	decoded.Unprotected[iana.HeaderParameterAlg] = iana.AlgorithmES256
	assert.ErrorContains(t, decoded.Verify(verifier, nil), "verifier'alg mismatch")

	decoded.Unprotected[iana.HeaderParameterAlg] = "not-an-int"
	assert.ErrorContains(t, decoded.Verify(verifier, nil), "invalid alg header")

	msg.Unprotected[iana.HeaderParameterAlg] = iana.AlgorithmES256
	assert.ErrorContains(t, msg.WithSign(signer, nil), "signer'alg mismatch")
}

func TestFullySpecifiedSignatureWithUnrestrictedKey(t *testing.T) {
	for _, alg := range []int{iana.AlgorithmEd25519, iana.AlgorithmESP256, iana.AlgorithmESP384, iana.AlgorithmESP512} {
		generate, public := ecdsa.GenerateKey, ecdsa.ToPublicKey
		if alg == iana.AlgorithmEd25519 {
			generate, public = ed25519.GenerateKeyWithAlg, ed25519.ToPublicKey
		}
		priv, err := generate(alg)
		require.NoError(t, err)
		pub, err := public(priv)
		require.NoError(t, err)
		delete(priv, iana.KeyParameterAlg)
		delete(pub, iana.KeyParameterAlg)
		signer, err := priv.Signer()
		require.NoError(t, err)
		verifier, err := pub.Verifier()
		require.NoError(t, err)
		msg := Sign1Message[[]byte]{Protected: Headers{iana.HeaderParameterAlg: alg}, Payload: []byte("message")}
		wire, err := msg.SignAndEncode(signer, nil)
		require.NoError(t, err)
		_, err = VerifySign1Message[[]byte](verifier, wire, nil)
		require.NoError(t, err)

		pub[iana.KeyParameterAlg] = pub.Alg() // explicitly restrict this key to the legacy algorithm
		_, err = VerifySign1Message[[]byte](verifier, wire, nil)
		assert.ErrorContains(t, err, "verifier'alg mismatch")
	}
}

func TestVerifyUsesAuthenticatedHashEnvelopeHeaders(t *testing.T) {
	signer, verifier := sign1TestKeys(t)
	msg := Sign1Message[[]byte]{
		Protected: Headers{iana.HeaderParameterPayloadHashAlg: iana.AlgorithmSHA_256},
		Payload:   make([]byte, 32),
	}
	wire, err := msg.SignAndEncode(signer, nil)
	require.NoError(t, err)
	decoded, err := VerifySign1Message[[]byte](verifier, wire, nil)
	require.NoError(t, err)
	decoded.Protected[iana.HeaderParameterPayloadHashAlg] = iana.AlgorithmSHA_512_256
	assert.Error(t, decoded.Verify(verifier, nil))
	_, err = decoded.HashEnvelope()
	assert.Error(t, err)
}
