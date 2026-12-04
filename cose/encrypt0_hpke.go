// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"errors"
	"fmt"
)

// EncryptHPKE encrypts a COSE_Encrypt0 message using COSE-HPKE Integrated
// Encryption (draft-ietf-cose-hpke-27 §3.2).
//
// `externalData` can be nil.
func (m *Encrypt0Message[T]) EncryptHPKE(sealer HPKESealer, externalData []byte) error {
	if m == nil {
		return errors.New("cose/cose: Encrypt0Message.EncryptHPKE: nil Encrypt0Message")
	}
	if sealer == nil {
		return errors.New("cose/cose: Encrypt0Message.EncryptHPKE: nil HPKESealer")
	}

	labels := sealer.HeaderLabels()
	alg, hasAlg := sealer.Alg()
	ctx, err := m.PrepareHPKEEncryption(labels, alg, hasAlg, sealer.Kid(), sealer.PSKID(), externalData)
	if err != nil {
		return err
	}

	plaintext, err := marshalPayload(m.Payload)
	if err != nil {
		m.pendingHPKE = nil
		m.hpkeAborted = true
		m.mm = nil
		return err
	}

	sealed, err := sealer.Seal(plaintext, ctx.AAD, ctx.Info)
	if err != nil {
		m.pendingHPKE = nil
		m.hpkeAborted = true
		m.mm = nil
		return err
	}
	if err := sealed.Validate(); err != nil {
		m.pendingHPKE = nil
		m.hpkeAborted = true
		m.mm = nil
		return err
	}

	normLabels, _ := labels.normalized()
	m.Unprotected[normLabels.EK] = append([]byte(nil), sealed.Enc...)
	m.mm.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	m.detached = false
	m.pendingHPKE = nil
	m.hpkeAborted = false
	return nil
}

// EncryptHPKEAndEncode encrypts and CBOR-encodes a COSE_Encrypt0 message using
// COSE-HPKE Integrated Encryption.
func (m *Encrypt0Message[T]) EncryptHPKEAndEncode(sealer HPKESealer, externalData []byte) ([]byte, error) {
	if err := m.EncryptHPKE(sealer, externalData); err != nil {
		return nil, err
	}
	return m.MarshalCBOR()
}

// EncryptHPKEDetached encrypts a COSE_Encrypt0 message using COSE-HPKE
// Integrated Encryption and returns the detached ciphertext; MarshalCBOR emits
// a nil ciphertext field.
func (m *Encrypt0Message[T]) EncryptHPKEDetached(sealer HPKESealer, externalData []byte) ([]byte, error) {
	if err := m.EncryptHPKE(sealer, externalData); err != nil {
		return nil, err
	}
	m.detached = true
	return append([]byte(nil), m.mm.Ciphertext...), nil
}

// PrepareHPKEEncryption prepares a COSE_Encrypt0 message for two-step /
// external COSE-HPKE Integrated Encryption, returning the Enc_structure AAD
// and empty HPKE info. Call SetHPKECiphertext with the resulting enc and
// ciphertext to finish the message.
func (m *Encrypt0Message[T]) PrepareHPKEEncryption(
	labels HPKEHeaderLabels,
	alg int,
	hasAlg bool,
	kid []byte,
	pskID []byte,
	externalData []byte,
) (HPKEContext, error) {
	if m == nil {
		return HPKEContext{}, errors.New("cose/cose: Encrypt0Message.PrepareHPKEEncryption: nil Encrypt0Message")
	}
	normLabels, err := labels.normalized()
	if err != nil {
		return HPKEContext{}, err
	}

	protNil := m.Protected == nil
	unprotNil := m.Unprotected == nil
	if protNil {
		m.Protected = Headers{}
	}
	if unprotNil {
		m.Unprotected = Headers{}
	}
	restoreMaps := func() {
		if protNil {
			m.Protected = nil
		}
		if unprotNil {
			m.Unprotected = nil
		}
	}

	protectedRaw, err := prepareHPKEHeaders(m.Protected, m.Unprotected, normLabels, alg, hasAlg, kid, false, pskID)
	if err != nil {
		restoreMaps()
		return HPKEContext{}, err
	}

	plaintext, err := marshalPayload(m.Payload)
	if err != nil {
		restoreMaps()
		return HPKEContext{}, err
	}

	pending, err := newPreparedHPKEHeaders(normLabels, m.Unprotected, plaintext)
	if err != nil {
		restoreMaps()
		return HPKEContext{}, err
	}

	delete(m.Unprotected, normLabels.EK)
	mm := &encrypt0Message{
		Protected:   protectedRaw,
		Unprotected: m.Unprotected,
	}
	aad := mm.toEnc(externalData)

	m.mm = mm
	m.toEnc = aad
	m.detached = false
	m.generatedIV = nil
	m.pendingHPKE = pending
	m.hpkeAborted = false

	var pskCopy []byte
	if pskID != nil {
		pskCopy = append([]byte(nil), pskID...)
	}
	return HPKEContext{AAD: aad, Info: []byte{}, PSKID: pskCopy}, nil
}

// SetHPKECiphertext attaches an externally produced COSE-HPKE encapsulated key
// (ek) and ciphertext to a COSE_Encrypt0 message.
func (m *Encrypt0Message[T]) SetHPKECiphertext(labels HPKEHeaderLabels, enc, ciphertext []byte, detached bool) error {
	if m == nil {
		return errors.New("cose/cose: Encrypt0Message.SetHPKECiphertext: nil Encrypt0Message")
	}
	if m.hpkeAborted {
		return errors.New("cose/cose: Encrypt0Message.SetHPKECiphertext: aborted COSE-HPKE encryption; call PrepareHPKEEncryption first")
	}
	normLabels, err := labels.normalized()
	if err != nil {
		return err
	}
	if err := (HPKESealed{Enc: enc, Ciphertext: ciphertext}).Validate(); err != nil {
		return err
	}

	if m.pendingHPKE != nil {
		if m.mm == nil {
			return errors.New("cose/cose: Encrypt0Message.SetHPKECiphertext: invalid prepared state")
		}
		if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
			return err
		}
		if err := validateHPKEHeaderPlacement(m.Protected, m.Unprotected, normLabels); err != nil {
			return err
		}
		if err := validateProtectedState(m.Protected, m.mm.Protected); err != nil {
			return err
		}
		plaintext, err := marshalPayload(m.Payload)
		if err != nil {
			return err
		}
		if err := m.pendingHPKE.check(normLabels, m.Unprotected, plaintext, true); err != nil {
			return err
		}
		m.Unprotected[normLabels.EK] = append([]byte(nil), enc...)
		m.mm.Unprotected = m.Unprotected
		m.mm.Ciphertext = append([]byte(nil), ciphertext...)
		m.detached = detached
		m.pendingHPKE = nil
		return nil
	}

	// Direct attachment without PrepareHPKEEncryption.
	if m.Protected == nil {
		m.Protected = Headers{}
	}
	if m.Unprotected == nil {
		m.Unprotected = Headers{}
	}
	if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
		return err
	}
	if err := validateHPKEHeaderPlacement(m.Protected, m.Unprotected, normLabels); err != nil {
		return err
	}

	var protectedRaw []byte
	if m.mm != nil && m.mm.Protected != nil {
		if err := validateProtectedState(m.Protected, m.mm.Protected); err != nil {
			return err
		}
		protectedRaw = m.mm.Protected
	} else {
		protectedRaw, err = m.Protected.Bytes()
		if err != nil {
			return err
		}
	}

	m.Unprotected[normLabels.EK] = append([]byte(nil), enc...)
	m.mm = &encrypt0Message{
		Protected:   protectedRaw,
		Unprotected: m.Unprotected,
		Ciphertext:  append([]byte(nil), ciphertext...),
	}
	m.detached = detached
	m.generatedIV = nil
	return nil
}

// PrepareHPKEDecryption validates COSE-HPKE Integrated Encryption headers and
// returns the Enc_structure AAD, empty info, encapsulated key, and optional
// PSK identifier for external HPKE decryption.
func (m *Encrypt0Message[T]) PrepareHPKEDecryption(
	labels HPKEHeaderLabels,
	alg int,
	hasAlg bool,
	pskID []byte,
	externalData []byte,
	understoodCrit ...any,
) (HPKEDecryptContext, error) {
	if m == nil {
		return HPKEDecryptContext{}, errors.New("cose/cose: Encrypt0Message.PrepareHPKEDecryption: nil Encrypt0Message")
	}
	if m.pendingHPKE != nil || m.hpkeAborted {
		return HPKEDecryptContext{}, errors.New("cose/cose: Encrypt0Message.PrepareHPKEDecryption: message has an incomplete COSE-HPKE encryption")
	}
	if m.mm == nil {
		return HPKEDecryptContext{}, errors.New("cose/cose: Encrypt0Message.PrepareHPKEDecryption: should call Encrypt0Message.UnmarshalCBOR")
	}
	if err := validateProtectedState(m.Protected, m.mm.Protected); err != nil {
		return HPKEDecryptContext{}, err
	}

	enc, extractedPSKID, err := extractHPKEDecryptionHeaders(
		m.Protected,
		m.Unprotected,
		labels,
		alg,
		hasAlg,
		pskID,
		understoodCrit,
	)
	if err != nil {
		return HPKEDecryptContext{}, err
	}

	aad := m.mm.toEnc(externalData)
	m.toEnc = aad
	return HPKEDecryptContext{
		AAD:   aad,
		Info:  []byte{},
		Enc:   enc,
		PSKID: extractedPSKID,
	}, nil
}

// DecryptHPKE decrypts a decoded COSE_Encrypt0 message using an HPKEOpener.
func (m *Encrypt0Message[T]) DecryptHPKE(opener HPKEOpener, externalData []byte) error {
	if m == nil {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKE: nil Encrypt0Message")
	}
	if opener == nil {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKE: nil HPKEOpener")
	}
	if m.mm == nil || len(m.mm.Ciphertext) == 0 {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKE: missing ciphertext; call UnmarshalCBOR or DecryptHPKEDetached")
	}

	alg, hasAlg := opener.Alg()
	ctx, err := m.PrepareHPKEDecryption(
		opener.HeaderLabels(),
		alg,
		hasAlg,
		opener.PSKID(),
		externalData,
		opener.UnderstoodCriticalHeaders()...,
	)
	if err != nil {
		return err
	}
	if err := checkHPKEKid(m.Protected, m.Unprotected, opener.Kid()); err != nil {
		return err
	}

	plaintext, err := opener.Open(ctx.Enc, m.mm.Ciphertext, ctx.AAD, ctx.Info)
	if err != nil {
		return fmt.Errorf("cose/cose: Encrypt0Message.DecryptHPKE: %w", err)
	}
	return decodePayload(plaintext, &m.Payload)
}

// DecryptHPKEDetached decrypts a detached-ciphertext COSE_Encrypt0 message
// using an HPKEOpener and the externally supplied ciphertext.
func (m *Encrypt0Message[T]) DecryptHPKEDetached(opener HPKEOpener, ciphertext, externalData []byte) error {
	if m == nil {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKEDetached: nil Encrypt0Message")
	}
	if m.mm == nil {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKEDetached: should call Encrypt0Message.UnmarshalCBOR")
	}
	if len(ciphertext) == 0 {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKEDetached: empty ciphertext")
	}
	if len(m.mm.Ciphertext) > 0 {
		return errors.New("cose/cose: Encrypt0Message.DecryptHPKEDetached: message already contains an attached ciphertext")
	}

	prev := m.mm.Ciphertext
	m.mm.Ciphertext = ciphertext
	m.detached = true
	if err := m.DecryptHPKE(opener, externalData); err != nil {
		m.mm.Ciphertext = prev
		return err
	}
	return nil
}

// DecryptEncrypt0HPKEMessage decodes and decrypts a COSE_Encrypt0 message
// encrypted with COSE-HPKE Integrated Encryption.
func DecryptEncrypt0HPKEMessage[T any](opener HPKEOpener, coseData, externalData []byte) (*Encrypt0Message[T], error) {
	m := &Encrypt0Message[T]{}
	if err := m.UnmarshalCBOR(coseData); err != nil {
		return nil, err
	}
	if err := m.DecryptHPKE(opener, externalData); err != nil {
		return nil, err
	}
	return m, nil
}

// DecryptEncrypt0HPKEMessageDetached decodes and decrypts a detached-ciphertext
// COSE_Encrypt0 message encrypted with COSE-HPKE Integrated Encryption.
func DecryptEncrypt0HPKEMessageDetached[T any](opener HPKEOpener, coseData, ciphertext, externalData []byte) (*Encrypt0Message[T], error) {
	m := &Encrypt0Message[T]{}
	if err := m.UnmarshalCBOR(coseData); err != nil {
		return nil, err
	}
	if err := m.DecryptHPKEDetached(opener, ciphertext, externalData); err != nil {
		return nil, err
	}
	return m, nil
}
