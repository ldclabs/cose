// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ldclabs/cose/cwt"
	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
	"github.com/ldclabs/cose/key/aesgcm"
)

// Provisional draft-ietf-cose-hpke-27 labels and algorithm IDs (test-only;
// intentionally omitted from iana until IANA allocates final values).
const (
	testDraftHPKEEK    = -4
	testDraftHPKEPSKID = -5
	testDraftHPKE0     = 35
	testDraftHPKE0KE   = 46
)

// toyHPKE is a deterministic authenticated toy HPKE provider for protocol
// state-machine and wire-format tests.
type toyHPKE struct {
	labels         HPKEHeaderLabels
	alg            int
	hasAlg         bool
	kid            []byte
	pskID          []byte
	understoodCrit []any
	secret         []byte
	failSeal       error
	badSealed      *HPKESealed
}

func newToyHPKE(alg int, hasAlg bool, kid, pskID []byte) *toyHPKE {
	return &toyHPKE{
		labels: HPKEHeaderLabels{EK: testDraftHPKEEK, PSKID: testDraftHPKEPSKID},
		alg:    alg,
		hasAlg: hasAlg,
		kid:    kid,
		pskID:  pskID,
		secret: []byte("toy-hpke-secret"),
	}
}

func (t *toyHPKE) Alg() (int, bool)                 { return t.alg, t.hasAlg }
func (t *toyHPKE) Kid() []byte                      { return t.kid }
func (t *toyHPKE) PSKID() []byte                    { return t.pskID }
func (t *toyHPKE) HeaderLabels() HPKEHeaderLabels   { return t.labels }
func (t *toyHPKE) UnderstoodCriticalHeaders() []any { return t.understoodCrit }

func (t *toyHPKE) deriveMask(enc, info, aad []byte, n int) []byte {
	out := make([]byte, n)
	var counter byte
	for off := 0; off < n; counter++ {
		h := sha256.New()
		h.Write(t.secret)
		h.Write(t.pskID)
		h.Write(enc)
		h.Write(info)
		h.Write(aad)
		h.Write([]byte{counter})
		sum := h.Sum(nil)
		copied := copy(out[off:], sum)
		off += copied
	}
	return out
}

func (t *toyHPKE) tag(enc, info, aad, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte("tag"))
	h.Write(t.secret)
	h.Write(t.pskID)
	h.Write(enc)
	h.Write(info)
	h.Write(aad)
	h.Write(body)
	return h.Sum(nil)[:16]
}

func (t *toyHPKE) Seal(plaintext, aad, info []byte) (HPKESealed, error) {
	if t.failSeal != nil {
		return HPKESealed{}, t.failSeal
	}
	if t.badSealed != nil {
		return *t.badSealed, nil
	}
	encSum := sha256.New()
	encSum.Write([]byte("enc"))
	encSum.Write(info)
	encSum.Write(aad)
	enc := encSum.Sum(nil)

	mask := t.deriveMask(enc, info, aad, len(plaintext))
	body := make([]byte, len(plaintext))
	for i := range plaintext {
		body[i] = plaintext[i] ^ mask[i]
	}
	ct := append(body, t.tag(enc, info, aad, body)...)
	return HPKESealed{Enc: enc, Ciphertext: ct}, nil
}

func (t *toyHPKE) Open(enc, ciphertext, aad, info []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, errors.New("short ciphertext")
	}
	body := ciphertext[:len(ciphertext)-16]
	gotTag := ciphertext[len(ciphertext)-16:]
	wantTag := t.tag(enc, info, aad, body)
	if !bytes.Equal(gotTag, wantTag) {
		return nil, errors.New("authentication tag mismatch")
	}
	mask := t.deriveMask(enc, info, aad, len(body))
	pt := make([]byte, len(body))
	for i := range body {
		pt[i] = body[i] ^ mask[i]
	}
	return pt, nil
}

func TestHPKEHeaderLabelsValidation(t *testing.T) {
	// Eligible draft / private / string labels.
	for _, okLabel := range []any{-4, -5, -65537, 65537, "app-ek"} {
		assert.True(t, CanBeHPKELabel(okLabel), "expected eligible label %v", okLabel)
	}

	// Reserved 0 and all registered non-HPKE COSE header & header-alg parameters are rejected.
	for _, badLabel := range []any{
		0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17,
		22, 23, 24, 25, 32, 33, 34, 35, 170, 171, 172,
		256, 257, 258, 259, 260, 269, 270, 394, 395, 396,
		-1, -2, -3, -20, -25, -29, -30, -31, -32, "",
	} {
		assert.False(t, CanBeHPKELabel(badLabel), "expected rejected label %v", badLabel)
	}

	labels, err := NewHPKEHeaderLabels(testDraftHPKEEK, testDraftHPKEPSKID)
	require.NoError(t, err)
	assert.Equal(t, testDraftHPKEEK, labels.EK)
	assert.Equal(t, testDraftHPKEPSKID, labels.PSKID)

	_, err = NewHPKEHeaderLabels(-4, -4)
	assert.ErrorContains(t, err, "must be distinct")
	_, err = NewHPKEHeaderLabels(iana.HeaderParameterAlg, -5)
	assert.ErrorContains(t, err, "invalid ek")
	_, err = NewHPKEHeaderLabels(-4, iana.HeaderAlgorithmParameterEphemeralKey)
	assert.ErrorContains(t, err, "invalid psk_id")
}

func TestHPKEEncrypt0IntegratedEncryption(t *testing.T) {
	t.Run("base mode, PSK mode, detached, typed payload, out-of-band", func(t *testing.T) {
		base := newToyHPKE(testDraftHPKE0, true, []byte("bob"), nil)
		msg := &Encrypt0Message[cwt.Claims]{
			Payload: cwt.Claims{Issuer: "ldc:ca", Subject: "pq-user", Expiration: 1900000000},
		}
		wire, err := msg.EncryptHPKEAndEncode(base, []byte("aad"))
		require.NoError(t, err)

		dec, err := DecryptEncrypt0HPKEMessage[cwt.Claims](base, wire, []byte("aad"))
		require.NoError(t, err)
		assert.Equal(t, "pq-user", dec.Payload.Subject)
		assert.Equal(t, []byte("bob"), dec.Unprotected[iana.HeaderParameterKid])

		// Wrong external AAD fails.
		_, err = DecryptEncrypt0HPKEMessage[cwt.Claims](base, wire, []byte("other"))
		assert.Error(t, err)

		// Detached ciphertext round-trip.
		detMsg := &Encrypt0Message[[]byte]{Payload: []byte("detached hpke payload")}
		detCT, err := detMsg.EncryptHPKEDetached(base, []byte("aad"))
		require.NoError(t, err)
		detWire, err := detMsg.MarshalCBOR()
		require.NoError(t, err)

		_, err = DecryptEncrypt0HPKEMessage[[]byte](base, detWire, []byte("aad"))
		assert.ErrorContains(t, err, "missing ciphertext")

		detDec, err := DecryptEncrypt0HPKEMessageDetached[[]byte](base, detWire, detCT, []byte("aad"))
		require.NoError(t, err)
		assert.Equal(t, []byte("detached hpke payload"), detDec.Payload)
		// An empty attached bstr still occupies the ciphertext field.
		attached := key.MustMarshalCBOR(encrypt0Message{Protected: detMsg.mm.Protected, Unprotected: detMsg.Unprotected, Ciphertext: []byte{}})
		_, err = DecryptEncrypt0HPKEMessageDetached[[]byte](base, attached, detCT, []byte("aad"))
		assert.ErrorContains(t, err, "attached ciphertext")

		// PSK mode with crit=[psk_id] is auto-understood ONLY in mode_psk.
		psk := newToyHPKE(testDraftHPKE0, true, []byte("bob"), []byte("psk-1"))
		pskMsg := &Encrypt0Message[[]byte]{
			Protected: Headers{
				iana.HeaderParameterCrit: []any{testDraftHPKEPSKID},
			},
			Payload: []byte("psk secret"),
		}
		pskWire, err := pskMsg.EncryptHPKEAndEncode(psk, nil)
		require.NoError(t, err)

		pskDec, err := DecryptEncrypt0HPKEMessage[[]byte](psk, pskWire, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte("psk secret"), pskDec.Payload)

		// mode_base opener rejects psk_id message.
		_, err = DecryptEncrypt0HPKEMessage[[]byte](base, pskWire, nil)
		assert.ErrorContains(t, err, "mode_base must not carry a psk_id")

		// Out-of-band suite (no alg header).
		oob := newToyHPKE(0, false, []byte("oob-kid"), nil)
		oobMsg := &Encrypt0Message[[]byte]{Payload: []byte("oob secret")}
		oobWire, err := oobMsg.EncryptHPKEAndEncode(oob, nil)
		require.NoError(t, err)
		assert.False(t, oobMsg.Protected.Has(iana.HeaderParameterAlg))

		oobDec, err := DecryptEncrypt0HPKEMessage[[]byte](oob, oobWire, nil)
		require.NoError(t, err)
		assert.Equal(t, []byte("oob secret"), oobDec.Payload)
	})

	t.Run("two-step prepare/set, rollback, aborted state, and hardening", func(t *testing.T) {
		labels, err := NewHPKEHeaderLabels(testDraftHPKEEK, testDraftHPKEPSKID)
		require.NoError(t, err)
		provider := newToyHPKE(testDraftHPKE0, true, []byte("bob"), nil)

		// Two-step round-trip.
		m := &Encrypt0Message[[]byte]{Payload: []byte("two-step payload")}
		ctx, err := m.PrepareHPKEEncryption(labels, testDraftHPKE0, true, []byte("bob"), nil, []byte("aad"))
		require.NoError(t, err)
		// MarshalCBOR rejected before SetHPKECiphertext.
		_, err = m.MarshalCBOR()
		assert.Error(t, err)

		// Mutating payload after Prepare is caught on SetHPKECiphertext.
		m.Payload = []byte("mutated")
		sealed, err := provider.Seal([]byte("two-step payload"), ctx.AAD, ctx.Info)
		require.NoError(t, err)
		assert.ErrorContains(t, m.SetHPKECiphertext(labels, sealed.Enc, sealed.Ciphertext, false), "payload changed")

		m.Payload = []byte("two-step payload")
		require.NoError(t, m.SetHPKECiphertext(labels, sealed.Enc, sealed.Ciphertext, false))
		wire, err := m.MarshalCBOR()
		require.NoError(t, err)

		var dec Encrypt0Message[[]byte]
		require.NoError(t, dec.UnmarshalCBOR(wire))
		dctx, err := dec.PrepareHPKEDecryption(labels, testDraftHPKE0, true, nil, []byte("aad"))
		require.NoError(t, err)
		pt, err := provider.Open(dctx.Enc, dctx.Ciphertext, dctx.AAD, dctx.Info)
		require.NoError(t, err)
		assert.Equal(t, []byte("two-step payload"), pt)

		// Transactional rollback: failed prepare does NOT leave alg/kid/psk_id mutated.
		badHeaders := &Encrypt0Message[[]byte]{
			Protected:   Headers{iana.HeaderParameterCrit: []any{999}}, // missing 999 in protected -> checkHeaders fails
			Unprotected: Headers{},
			Payload:     []byte("x"),
		}
		_, err = badHeaders.PrepareHPKEEncryption(labels, testDraftHPKE0, true, []byte("bob"), []byte("psk-1"), nil)
		assert.ErrorContains(t, err, "not in the protected bucket")
		assert.False(t, badHeaders.Protected.Has(iana.HeaderParameterAlg))
		assert.False(t, badHeaders.Protected.Has(testDraftHPKEPSKID))
		assert.False(t, badHeaders.Unprotected.Has(iana.HeaderParameterKid))

		// Aborted Seal prevents stray SetHPKECiphertext.
		failing := newToyHPKE(testDraftHPKE0, true, nil, nil)
		failing.failSeal = errors.New("hsm offline")
		aborted := &Encrypt0Message[[]byte]{Payload: []byte("secret")}
		assert.ErrorContains(t, aborted.EncryptHPKE(failing, nil), "hsm offline")
		assert.ErrorContains(t, aborted.SetHPKECiphertext(labels, sealed.Enc, sealed.Ciphertext, false), "aborted COSE-HPKE")

		// Empty enc or empty ciphertext from Seal rejected.
		emptyEnc := newToyHPKE(testDraftHPKE0, true, nil, nil)
		emptyEnc.badSealed = &HPKESealed{Enc: []byte{}, Ciphertext: []byte{1, 2}}
		assert.ErrorContains(t, (&Encrypt0Message[[]byte]{Payload: []byte("x")}).EncryptHPKE(emptyEnc, nil), "enc must not be empty")

		// Empty non-nil psk_id rejected on both seal and open.
		emptyPSK := newToyHPKE(testDraftHPKE0, true, nil, []byte{})
		assert.ErrorContains(t, (&Encrypt0Message[[]byte]{Payload: []byte("x")}).EncryptHPKE(emptyPSK, nil), "non-empty psk_id")
		_, err = DecryptEncrypt0HPKEMessage[[]byte](emptyPSK, wire, []byte("aad"))
		assert.ErrorContains(t, err, "non-empty psk_id")

		// IV and Partial IV rejected.
		ivMsg := &Encrypt0Message[[]byte]{
			Unprotected: Headers{iana.HeaderParameterIV: []byte("123456789012")},
			Payload:     []byte("x"),
		}
		assert.ErrorContains(t, ivMsg.EncryptHPKE(provider, nil), "must not carry IV")

		// Unknown critical header fails closed; kid check is deferred until after crit check.
		unknownCritMsg := &Encrypt0Message[[]byte]{
			Protected: Headers{
				iana.HeaderParameterCrit: []any{777},
				777:                      "ext",
			},
			Payload: []byte("x"),
		}
		critWire, err := unknownCritMsg.EncryptHPKEAndEncode(provider, nil)
		require.NoError(t, err)
		wrongKid := newToyHPKE(testDraftHPKE0, true, []byte("alice"), nil)
		_, err = DecryptEncrypt0HPKEMessage[[]byte](wrongKid, critWire, nil)
		assert.ErrorContains(t, err, "unsupported critical header")

		wrongKid.understoodCrit = []any{777}
		_, err = DecryptEncrypt0HPKEMessage[[]byte](wrongKid, critWire, nil)
		assert.ErrorContains(t, err, "kid mismatch")
	})
}

func TestHPKERecipientKeyEncryptionAndDraft27Vectors(t *testing.T) {
	t.Run("COSE_Encrypt + COSE_Recipient key encryption round-trip", func(t *testing.T) {
		cekKey, err := aesgcm.GenerateKey(iana.AlgorithmA128GCM)
		require.NoError(t, err)
		cek, err := cekKey.GetBytes(iana.SymmetricKeyParameterK)
		require.NoError(t, err)
		encryptor, err := cekKey.Encryptor()
		require.NoError(t, err)

		sealer := newToyHPKE(testDraftHPKE0KE, true, []byte("bob"), []byte("psk-rcpt"))
		rcpt := &Recipient{}
		require.NoError(t, rcpt.EncryptCEKHPKE(sealer, cek, iana.AlgorithmA128GCM, []byte("extra"), []byte("rcpt-aad")))
		assert.Equal(t, []byte("bob"), rcpt.Protected[iana.HeaderParameterKid])

		encMsg := &EncryptMessage[[]byte]{
			Protected: Headers{iana.HeaderParameterAlg: iana.AlgorithmA128GCM},
			Payload:   []byte("multi-recipient PQ content"),
		}
		require.NoError(t, encMsg.AddRecipient(rcpt))
		wire, err := encMsg.EncryptAndEncode(encryptor, []byte("msg-aad"))
		require.NoError(t, err)

		var decoded EncryptMessage[[]byte]
		require.NoError(t, decoded.UnmarshalCBOR(wire))
		require.Len(t, decoded.Recipients(), 1)

		gotCEK, err := decoded.Recipients()[0].DecryptCEKHPKE(sealer, iana.AlgorithmA128GCM, []byte("extra"), []byte("rcpt-aad"))
		require.NoError(t, err)
		assert.Equal(t, cek, gotCEK)

		recKey := key.Key{
			iana.KeyParameterKty:        iana.KeyTypeSymmetric,
			iana.KeyParameterAlg:        iana.AlgorithmA128GCM,
			iana.SymmetricKeyParameterK: gotCEK,
		}
		decEnc, err := recKey.Encryptor()
		require.NoError(t, err)
		require.NoError(t, decoded.Decrypt(decEnc, []byte("msg-aad")))
		assert.Equal(t, []byte("multi-recipient PQ content"), decoded.Payload)
	})

	t.Run("non-canonical recipient protected wire bytes preserved in Recipient_structure", func(t *testing.T) {
		// Non-canonical protected map {4: h'626f62', 1: 46} (key 4 before key 1).
		nonCanonProt := key.HexBytesify("a20443626f6201182e")
		rcptWire := key.MustMarshalCBOR([]any{
			nonCanonProt,
			map[any]any{testDraftHPKEEK: []byte{1, 2, 3, 4}},
			[]byte{5, 6, 7, 8},
		})
		var r Recipient
		require.NoError(t, r.UnmarshalCBOR(rcptWire))
		forwarded, err := r.MarshalCBOR()
		require.NoError(t, err)
		assert.Equal(t, rcptWire, forwarded)

		rs, err := r.HPKERecipientStructure(iana.AlgorithmA128GCM, nil)
		require.NoError(t, err)
		assert.Equal(t, nonCanonProt, rs.Protected)

		encodedInfo, err := rs.MarshalCBOR()
		require.NoError(t, err)
		expectedInfo := key.MustMarshalCBOR([]any{
			HPKERecipientContext,
			iana.AlgorithmA128GCM,
			nonCanonProt,
			[]byte{},
		})
		assert.Equal(t, expectedInfo, encodedInfo)
	})

	t.Run("out-of-band HPKE recipient validation and nested recipient rejection", func(t *testing.T) {
		oob := newToyHPKE(0, false, nil, nil)
		r := &Recipient{}
		require.NoError(t, r.EncryptCEKHPKE(oob, bytes.Repeat([]byte{0x42}, 16), iana.AlgorithmA128GCM, nil, nil))
		assert.NoError(t, r.Validate())
		unknown := &Recipient{Unprotected: Headers{"trace-id": []byte("trace")}, Ciphertext: r.Ciphertext}
		assert.ErrorContains(t, unknown.Validate(), `missing "alg"`)

		var received Recipient
		require.NoError(t, received.UnmarshalCBOR(r.Bytesify()))
		_, err := received.PrepareHPKECEKDecryption(oob.labels, 0, false, nil, iana.AlgorithmA128GCM, nil, nil)
		require.NoError(t, err)

		// Nested recipients forbidden for COSE-HPKE.
		parent := &Recipient{}
		require.NoError(t, parent.AddRecipient(&Recipient{Unprotected: Headers{iana.HeaderParameterAlg: iana.AlgorithmDirect}}))
		assert.ErrorContains(t, parent.EncryptCEKHPKE(oob, bytes.Repeat([]byte{0x42}, 16), iana.AlgorithmA128GCM, nil, nil), "nested recipients")
	})

	t.Run("official draft-ietf-cose-hpke-27 §5.1 and §5.2 wire examples", func(t *testing.T) {
		// §5.1 COSE_Encrypt0 (alg = 35, kid = "bob", ek = -4).
		encrypt0Hex := "d08344a1011823a20443626f622358410457229bdd99407b384a9e59fa15" +
			"53224d58b106e9ebebdaa06d2126bd96757674847669966ecb0dcdf21af5" +
			"623f19f0b799b0cddf3ee930b739dd474f6282de0158253f3c1595e9d252" +
			"e816215a9ce73f47ba4b57acb06ecc39ca5a03a14108bbe7807af5688d61"

		var m0 Encrypt0Message[[]byte]
		require.NoError(t, m0.UnmarshalCBOR(key.HexBytesify(encrypt0Hex)))
		labels, err := NewHPKEHeaderLabels(testDraftHPKEEK, testDraftHPKEPSKID)
		require.NoError(t, err)
		ctx0, err := m0.PrepareHPKEDecryption(labels, 35, true, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, 65, len(ctx0.Enc))
		assert.Equal(t, byte(0x04), ctx0.Enc[0])
		assert.Empty(t, ctx0.Info)
		assert.Equal(t, key.MustMarshalCBOR([]any{"Encrypt0", key.HexBytesify("a1011823"), []byte{}}), ctx0.AAD)
		assert.NoError(t, checkHPKEKid(m0.Protected, m0.Unprotected, []byte("bob")))

		// §5.2 COSE_Encrypt + COSE_Recipient (outer alg = 1, recipient alg = 46, kid = "bob").
		encryptHex := "d8608443a10101a1055089115f10ecc1c7fd834442cb87929bc15825534d" +
			"b92f5366e3cadd096774a9576bb8d8867e75ea38c329ecfc7b8793c5a4ae" +
			"9603e5b0b6818349a201182e0443626f62a12358410417cd85837981ddb1" +
			"4963061ab5fb7308988eb922f87cf6cf6ef83556f7657922c9815947e41b" +
			"9bc932e48c6f1c4677d9a5506a30d694587628b5193a4cde2f3f58204b50" +
			"8a340e463c317f4e62fb8d08c887cac4788087ad022562d05855a50ca4a0"

		var m2 EncryptMessage[[]byte]
		require.NoError(t, m2.UnmarshalCBOR(key.HexBytesify(encryptHex)))
		require.Len(t, m2.Recipients(), 1)
		rcpt := m2.Recipients()[0]
		ctx2, err := rcpt.PrepareHPKECEKDecryption(labels, 46, true, nil, iana.AlgorithmA128GCM, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, 65, len(ctx2.Enc))
		assert.Equal(t, byte(0x04), ctx2.Enc[0])
		expectedInfo := key.MustMarshalCBOR([]any{
			"HPKE Recipient",
			iana.AlgorithmA128GCM,
			key.HexBytesify("a201182e0443626f62"),
			[]byte{},
		})
		assert.Equal(t, expectedInfo, ctx2.Info)
		assert.NoError(t, checkHPKEKid(rcpt.Protected, rcpt.Unprotected, []byte("bob")))
	})
}

func TestHPKEPrepareErrorsLeaveHeadersIntact(t *testing.T) {
	provider := newToyHPKE(testDraftHPKE0, true, []byte("bob"), []byte("psk"))
	prot, unprot := Headers{}, Headers{}
	msg := Encrypt0Message[any]{Protected: prot, Unprotected: unprot, Payload: make(chan int)}
	require.Error(t, msg.EncryptHPKE(provider, nil))
	assert.Empty(t, prot)
	assert.Empty(t, unprot)
	msg.Payload = []byte("retry")
	require.NoError(t, msg.EncryptHPKE(provider, nil))
	assert.Contains(t, prot, iana.HeaderParameterAlg)
	assert.Contains(t, unprot, provider.labels.EK)

	r := Recipient{Protected: Headers{}, Unprotected: Headers{"metadata": make(chan int)}}
	require.Error(t, r.EncryptCEKHPKE(provider, []byte("cek"), iana.AlgorithmA128GCM, nil, nil))
	assert.Empty(t, r.Protected)
	delete(r.Unprotected, "metadata")
	require.NoError(t, r.EncryptCEKHPKE(provider, []byte("cek"), iana.AlgorithmA128GCM, nil, nil))
}

func TestHPKERecipientRequiresCompletedSealToMarshal(t *testing.T) {
	provider := newToyHPKE(testDraftHPKE0KE, true, nil, nil)
	r := &Recipient{}
	parent := &Recipient{}
	require.NoError(t, parent.AddRecipient(r))
	_, err := r.PrepareHPKECEKEncryption(provider.labels, provider.alg, true, nil, nil, iana.AlgorithmA128GCM, nil, nil)
	require.NoError(t, err)
	_, err = parent.MarshalCBOR()
	assert.Error(t, err)
	provider.failSeal = errors.New("HSM offline")
	require.Error(t, r.EncryptCEKHPKE(provider, []byte("cek"), iana.AlgorithmA128GCM, nil, nil))
	_, err = r.MarshalCBOR()
	assert.Error(t, err)

	provider.failSeal = nil
	ctx, err := r.PrepareHPKECEKEncryption(provider.labels, provider.alg, true, nil, nil, iana.AlgorithmA128GCM, nil, nil)
	require.NoError(t, err)
	sealed, err := provider.Seal(nil, ctx.AAD, ctx.Info)
	require.NoError(t, err)
	require.NoError(t, r.SetHPKEEncryptedCEK(provider.labels, sealed.Enc, sealed.Ciphertext))
	_, err = r.DecryptCEKHPKE(provider, iana.AlgorithmA128GCM, nil, nil)
	assert.ErrorContains(t, err, "cek must not be empty")
}

func TestHPKEEmptyPlaintext(t *testing.T) {
	provider := newToyHPKE(testDraftHPKE0, true, nil, nil)
	empty := &Encrypt0Message[[]byte]{Payload: []byte{}}
	wire, err := empty.EncryptHPKEAndEncode(provider, nil)
	require.NoError(t, err)
	decoded := &Encrypt0Message[[]byte]{Payload: []byte("previous message")}
	require.NoError(t, decoded.UnmarshalCBOR(wire))
	require.NoError(t, decoded.DecryptHPKE(provider, nil))
	assert.Empty(t, decoded.Payload)
	_, err = DecryptEncrypt0HPKEMessage[cwt.Claims](provider, wire, nil)
	assert.Error(t, err)
}

// stdlibPQHPKE adapts Go 1.26's standard library crypto/hpke (MLKEM768X25519 +
// HKDF-SHA256 + AES-128-GCM) to COSE-HPKE HPKESealer / HPKEOpener.
type stdlibPQHPKE struct {
	pub    hpke.PublicKey
	priv   hpke.PrivateKey
	alg    int
	hasAlg bool
	kid    []byte
	labels HPKEHeaderLabels
}

func (s *stdlibPQHPKE) Alg() (int, bool)                 { return s.alg, s.hasAlg }
func (s *stdlibPQHPKE) Kid() []byte                      { return s.kid }
func (s *stdlibPQHPKE) PSKID() []byte                    { return nil }
func (s *stdlibPQHPKE) HeaderLabels() HPKEHeaderLabels   { return s.labels }
func (s *stdlibPQHPKE) UnderstoodCriticalHeaders() []any { return nil }

func (s *stdlibPQHPKE) Seal(plaintext, aad, info []byte) (HPKESealed, error) {
	enc, sender, err := hpke.NewSender(s.pub, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
	if err != nil {
		return HPKESealed{}, err
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return HPKESealed{}, err
	}
	return HPKESealed{Enc: enc, Ciphertext: ct}, nil
}

func (s *stdlibPQHPKE) Open(enc, ciphertext, aad, info []byte) ([]byte, error) {
	rec, err := hpke.NewRecipient(enc, s.priv, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
	if err != nil {
		return nil, err
	}
	return rec.Open(aad, ciphertext)
}

func TestCOSEHPKEWithStdlibMLKEM768X25519(t *testing.T) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	require.NoError(t, err)
	labels, err := NewHPKEHeaderLabels(testDraftHPKEEK, testDraftHPKEPSKID)
	require.NoError(t, err)

	provider := &stdlibPQHPKE{
		pub:    priv.PublicKey(),
		priv:   priv,
		alg:    0,
		hasAlg: false, // out-of-band PQ hybrid suite until IANA allocates final ID
		kid:    []byte("pq-hpke-1"),
		labels: labels,
	}

	// 1. Integrated Encryption (COSE_Encrypt0) with real MLKEM768X25519.
	m0 := &Encrypt0Message[[]byte]{Payload: []byte("real ML-KEM-768+X25519 integrated encryption")}
	wire0, err := m0.EncryptHPKEAndEncode(provider, []byte("aad"))
	require.NoError(t, err)
	dec0, err := DecryptEncrypt0HPKEMessage[[]byte](provider, wire0, []byte("aad"))
	require.NoError(t, err)
	assert.Equal(t, []byte("real ML-KEM-768+X25519 integrated encryption"), dec0.Payload)

	// 2. Key Encryption (COSE_Encrypt + COSE_Recipient) with real MLKEM768X25519.
	cekKey, err := aesgcm.GenerateKey(iana.AlgorithmA256GCM)
	require.NoError(t, err)
	cek, err := cekKey.GetBytes(iana.SymmetricKeyParameterK)
	require.NoError(t, err)
	enc, err := cekKey.Encryptor()
	require.NoError(t, err)

	rcpt := &Recipient{}
	require.NoError(t, rcpt.EncryptCEKHPKE(provider, cek, iana.AlgorithmA256GCM, nil, nil))
	assert.NoError(t, rcpt.Validate())

	m2 := &EncryptMessage[[]byte]{
		Protected: Headers{iana.HeaderParameterAlg: iana.AlgorithmA256GCM},
		Payload:   []byte("real ML-KEM-768+X25519 key encryption"),
	}
	require.NoError(t, m2.AddRecipient(rcpt))
	wire2, err := m2.EncryptAndEncode(enc, []byte("outer-aad"))
	require.NoError(t, err)

	var decoded EncryptMessage[[]byte]
	require.NoError(t, decoded.UnmarshalCBOR(wire2))
	gotCEK, err := decoded.Recipients()[0].DecryptCEKHPKE(provider, iana.AlgorithmA256GCM, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, cek, gotCEK)

	decEnc, err := (key.Key{
		iana.KeyParameterKty:        iana.KeyTypeSymmetric,
		iana.KeyParameterAlg:        iana.AlgorithmA256GCM,
		iana.SymmetricKeyParameterK: gotCEK,
	}).Encryptor()
	require.NoError(t, err)
	require.NoError(t, decoded.Decrypt(decEnc, []byte("outer-aad")))
	assert.Equal(t, []byte("real ML-KEM-768+X25519 key encryption"), decoded.Payload)
}
