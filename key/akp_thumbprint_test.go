// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package key

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	_ "crypto/sha512"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ldclabs/cose/iana"
)

func TestAKPKeyAndKtyGuards(t *testing.T) {
	pub65 := bytes.Repeat([]byte{0x11}, 1952)
	seed := bytes.Repeat([]byte{0x22}, MLDSASeedSize)

	pubKey, err := NewAKPPublicKey(iana.AlgorithmML_DSA_65, pub65)
	require.NoError(t, err)
	assert.Equal(t, iana.KeyTypeAKP, pubKey.Kty())
	assert.Equal(t, Alg(iana.AlgorithmML_DSA_65), pubKey.Alg())

	gotPub, err := pubKey.AKPPub()
	require.NoError(t, err)
	assert.Equal(t, pub65, gotPub)
	gotPriv, err := pubKey.AKPPriv()
	require.NoError(t, err)
	assert.Nil(t, gotPriv)

	wire, err := pubKey.MarshalCBOR()
	require.NoError(t, err)
	var decoded Key
	require.NoError(t, decoded.UnmarshalCBOR(wire))
	assert.Equal(t, pubKey.Bytesify(), decoded.Bytesify())

	privKey, err := NewAKPPrivateKey(iana.AlgorithmML_DSA_65, pub65, seed)
	require.NoError(t, err)
	gotPriv, err = privKey.AKPPriv()
	require.NoError(t, err)
	assert.Equal(t, seed, gotPriv)

	// Wire-boundary enforcement for ML-DSA sizes even without key/mldsa imported.
	_, err = NewAKPPublicKey(iana.AlgorithmML_DSA_44, bytes.Repeat([]byte{0x01}, 100))
	assert.ErrorContains(t, err, "must be 1312 bytes")

	_, err = NewAKPPrivateKey(iana.AlgorithmML_DSA_87, bytes.Repeat([]byte{0x01}, 2592), bytes.Repeat([]byte{0x02}, 16))
	assert.ErrorContains(t, err, "must be 32 bytes")

	badRaw := MustMarshalCBOR(map[any]any{
		iana.KeyParameterKty:    iana.KeyTypeAKP,
		iana.KeyParameterAlg:    iana.AlgorithmML_DSA_44,
		iana.AKPKeyParameterPub: []byte{1, 2, 3},
	})
	var badDecoded Key
	assert.ErrorContains(t, badDecoded.UnmarshalCBOR(badRaw), "must be 1312 bytes")
	assert.Nil(t, badDecoded)

	badKey := Key{iana.KeyParameterKty: iana.KeyTypeAKP}
	assert.Nil(t, badKey.Bytesify())
	_, err = badKey.MarshalText()
	assert.Error(t, err)
	_, err = json.Marshal(badKey)
	assert.Error(t, err)
	text, err := ByteStr(badRaw).MarshalText()
	require.NoError(t, err)
	assert.ErrorContains(t, badDecoded.UnmarshalText(text), "must be 1312 bytes")
	encoded, err := json.Marshal(ByteStr(badRaw))
	require.NoError(t, err)
	assert.ErrorContains(t, json.Unmarshal(encoded, &badDecoded), "must be 1312 bytes")

	// Non-ML-DSA future AKP algorithm passes structural validation when non-empty.
	customAKP, err := NewAKPPublicKey(-99999, []byte{1, 2, 3, 4})
	require.NoError(t, err)
	assert.NoError(t, customAKP.CheckAKP())

	// AKPPub / AKPPriv reject non-AKP keys before reading -1 / -2.
	okp := Key{
		iana.KeyParameterKty:    iana.KeyTypeOKP,
		iana.OKPKeyParameterCrv: iana.EllipticCurveEd25519,
		iana.OKPKeyParameterX:   bytes.Repeat([]byte{0xaa}, 32),
	}
	_, err = okp.AKPPub()
	assert.ErrorContains(t, err, `expected "AKP":7`)
	_, err = okp.AKPPriv()
	assert.ErrorContains(t, err, `expected "AKP":7`)

	// Non-OKP/EC2 keys must NOT treat parameter -1 as an elliptic curve in Alg() or tripleKey().
	walnut := Key{
		iana.KeyParameterKty:        iana.KeyTypeWalnutDSA,
		iana.WalnutDSAKeyParameterN: iana.EllipticCurveP_256, // label -1 is N, not crv!
	}
	assert.Equal(t, Alg(iana.AlgorithmReserved), walnut.Alg())
	assert.Equal(t, tripleKey{iana.KeyTypeWalnutDSA, 0, 0}, walnut.tripleKey())

	akpBadMinus1 := Key{
		iana.KeyParameterKty: iana.KeyTypeAKP,
		iana.KeyParameterAlg: iana.AlgorithmML_DSA_65,
		-1:                   iana.EllipticCurveP_256,
	}
	assert.Equal(t, tripleKey{iana.KeyTypeAKP, iana.AlgorithmML_DSA_65, 0}, akpBadMinus1.tripleKey())
}

func TestRFC9679Thumbprints(t *testing.T) {
	// RFC 9679 §6 official EC2 vector (with optional kid included).
	rfc9679KeyBytes := HexBytesify(
		"A50102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108D" +
			"E439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9" +
			"EECD0084D19C025820496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FA" +
			"DD1669DA253EC",
	)
	expectedInput := HexBytesify(
		"A40102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE" +
			"108DE439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0" +
			"CA7CA7E9EECD0084D19C",
	)
	expectedDigest := HexBytesify("496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec")

	var ec2 Key
	require.NoError(t, UnmarshalCBOR(rfc9679KeyBytes, &ec2))

	input, err := ec2.ThumbprintInput()
	require.NoError(t, err)
	assert.Equal(t, expectedInput, input)

	digest, err := ec2.Thumbprint(0) // defaults to SHA-256
	require.NoError(t, err)
	assert.Equal(t, expectedDigest, digest)

	// Optional fields (alg, key_ops, d) do not affect the thumbprint.
	ec2[iana.KeyParameterAlg] = iana.AlgorithmES256
	ec2[iana.KeyParameterKeyOps] = Ops{iana.KeyOperationVerify}
	ec2[iana.EC2KeyParameterD] = bytes.Repeat([]byte{0x99}, 32)
	digestWithExtras, err := ec2.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, expectedDigest, digestWithExtras)

	// RFC 9679 §4.2: compressed EC2 key (boolean y) must be rejected.
	compressed := Key{
		iana.KeyParameterKty:    iana.KeyTypeEC2,
		iana.EC2KeyParameterCrv: iana.EllipticCurveP_256,
		iana.EC2KeyParameterX:   bytes.Repeat([]byte{0x01}, 32),
		iana.EC2KeyParameterY:   true,
	}
	_, err = compressed.ThumbprintInput()
	assert.ErrorContains(t, err, "compressed EC2")

	// OKP, RSA, Symmetric, HSS-LMS, and AKP thumbprints.
	for _, tc := range []struct {
		name string
		key  Key
	}{
		{
			"OKP",
			Key{
				iana.KeyParameterKty:    iana.KeyTypeOKP,
				iana.OKPKeyParameterCrv: iana.EllipticCurveEd25519,
				iana.OKPKeyParameterX:   bytes.Repeat([]byte{0x05}, 32),
				iana.OKPKeyParameterD:   bytes.Repeat([]byte{0x06}, 32),
			},
		},
		{
			"RSA",
			Key{
				iana.KeyParameterKty:  iana.KeyTypeRSA,
				iana.RSAKeyParameterN: []byte{0x01, 0x02, 0x03},
				iana.RSAKeyParameterE: []byte{0x01, 0x00, 0x01},
			},
		},
		{
			"Symmetric",
			Key{
				iana.KeyParameterKty:        iana.KeyTypeSymmetric,
				iana.SymmetricKeyParameterK: bytes.Repeat([]byte{0x07}, 16),
			},
		},
		{
			"HSS_LMS",
			Key{
				iana.KeyParameterKty:        iana.KeyTypeHSS_LMS,
				iana.HSS_LMSKeyParameterPub: []byte{0x08, 0x09},
			},
		},
		{
			"AKP",
			Key{
				iana.KeyParameterKty:     iana.KeyTypeAKP,
				iana.KeyParameterAlg:     iana.AlgorithmML_DSA_44,
				iana.AKPKeyParameterPub:  bytes.Repeat([]byte{0x0a}, 1312),
				iana.AKPKeyParameterPriv: bytes.Repeat([]byte{0x0b}, 32),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, err := tc.key.ThumbprintInput()
			require.NoError(t, err)
			assert.NotEmpty(t, in)
			tp, err := tc.key.Thumbprint(crypto.SHA384)
			require.NoError(t, err)
			assert.Len(t, tp, 48)
		})
	}

	// AKP thumbprint excludes priv and kid (RFC 9964 §6).
	akpPub, err := NewAKPPublicKey(iana.AlgorithmML_DSA_44, bytes.Repeat([]byte{0x0a}, 1312))
	require.NoError(t, err)
	akpPriv, err := NewAKPPrivateKey(iana.AlgorithmML_DSA_44, bytes.Repeat([]byte{0x0a}, 1312), bytes.Repeat([]byte{0x0b}, 32))
	require.NoError(t, err)
	akpPriv.SetKid([]byte("ignored"))
	tpPub, err := akpPub.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	tpPriv, err := akpPriv.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, tpPub, tpPriv)

	for _, k := range []Key{
		{iana.KeyParameterKty: iana.KeyTypeOKP, -1: "Ed25519", -2: []byte{1}},
		{iana.KeyParameterKty: iana.KeyTypeEC2, -1: "P-256", -2: []byte{1}, -3: []byte{2}},
		{iana.KeyParameterKty: iana.KeyTypeAKP, iana.KeyParameterAlg: "custom", -1: []byte{1}},
	} {
		_, err := k.ThumbprintInput()
		assert.Error(t, err)
	}
}

func TestThumbprintPreservesP521CoordinateWidth(t *testing.T) {
	curve := elliptic.P521().Params()
	k := Key{
		iana.KeyParameterKty:    iana.KeyTypeEC2,
		iana.EC2KeyParameterCrv: iana.EllipticCurveP_521,
		iana.EC2KeyParameterX:   curve.Gx.Bytes(),
		iana.EC2KeyParameterY:   curve.Gy.Bytes(),
	}
	input, err := k.ThumbprintInput()
	require.NoError(t, err)
	k[iana.EC2KeyParameterX] = curve.Gx.FillBytes(make([]byte, 66))
	k[iana.EC2KeyParameterY] = curve.Gy.FillBytes(make([]byte, 66))
	assert.Equal(t, k.Bytesify(), input)
}
