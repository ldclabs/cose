// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"errors"
	"fmt"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

// Recipient represents a COSE_recipient object.
//
// Reference https://datatracker.ietf.org/doc/html/rfc9052#name-enveloped-cose-structure.
type Recipient struct {
	Protected   Headers
	Unprotected Headers
	Ciphertext  []byte

	context     string // "Enc_Recipient", "Mac_Recipient", "Rec_Recipient"
	recipients  []*Recipient
	protected   []byte
	hpkeLabels  HPKEHeaderLabels
	pendingHPKE *preparedHPKEHeaders
	hpkeAborted bool
}

// AddRecipient add a Recipient to the COSE_Recipient object.
//
// Reference https://datatracker.ietf.org/doc/html/rfc9052#name-two-layers-of-recipient-inf.
func (m *Recipient) AddRecipient(recipient *Recipient) error {
	if recipient == nil {
		return errors.New("cose/cose: Recipient.AddRecipient: nil Recipient")
	}
	if recipient == m {
		return errors.New("cose/cose: Recipient.AddRecipient: should not add itself")
	}
	if recipient.context != "" {
		return fmt.Errorf("cose/cose: Recipient.AddRecipient: should not have %q context",
			recipient.context)
	}

	if len(recipient.recipients) > 0 {
		return errors.New("cose/cose: Recipient.AddRecipient: should not have nested recipients")
	}

	recipient.context = "Rec_Recipient"
	m.recipients = append(m.recipients, recipient)
	return nil
}

func (m *Recipient) Recipients() []*Recipient {
	return m.recipients
}

// recipient (content key distribution) algorithm classes, RFC 9052 §8.5.
const (
	recipientClassOther = iota
	recipientClassDirect
	recipientClassKeyWrap
	recipientClassKeyTransport
	recipientClassDirectKeyAgreement
	recipientClassKeyAgreementKeyWrap
)

// recipientClass maps a registered recipient algorithm to its §8.5 class.
func recipientClass(alg int) int {
	switch alg {
	case iana.AlgorithmDirect,
		iana.AlgorithmDirect_HKDF_SHA_256, iana.AlgorithmDirect_HKDF_SHA_512,
		iana.AlgorithmDirect_HKDF_AES_128, iana.AlgorithmDirect_HKDF_AES_256:
		return recipientClassDirect

	case iana.AlgorithmA128KW, iana.AlgorithmA192KW, iana.AlgorithmA256KW:
		return recipientClassKeyWrap

	case iana.AlgorithmRSAES_OAEP_SHA_512, iana.AlgorithmRSAES_OAEP_SHA_256,
		iana.AlgorithmRSAES_OAEP_RFC_8017_default:
		return recipientClassKeyTransport

	case iana.AlgorithmECDH_ES_HKDF_256, iana.AlgorithmECDH_ES_HKDF_512,
		iana.AlgorithmECDH_SS_HKDF_256, iana.AlgorithmECDH_SS_HKDF_512:
		return recipientClassDirectKeyAgreement

	case iana.AlgorithmECDH_ES_A128KW, iana.AlgorithmECDH_ES_A192KW, iana.AlgorithmECDH_ES_A256KW,
		iana.AlgorithmECDH_SS_A128KW, iana.AlgorithmECDH_SS_A192KW, iana.AlgorithmECDH_SS_A256KW:
		return recipientClassKeyAgreementKeyWrap

	default:
		return recipientClassOther
	}
}

// Validate checks the recipient layer against the structural rules in
// RFC 9052 §8.5 for the recipient (content key distribution) algorithm.
//
// It is an opt-in check: the decoder and marshaler treat Recipient as a
// generic structural container (recipient cryptography is delegated to the
// application), so call Validate explicitly when strict conformance to a
// specific recipient algorithm class is desired. Nested recipients are
// validated recursively. For a decoded HPKE recipient with an out-of-band
// suite, use PrepareHPKECEKDecryption with the negotiated labels.
//
// Reference https://datatracker.ietf.org/doc/html/rfc9052#section-8.5.
func (m *Recipient) Validate() error {
	if m == nil {
		return errors.New("cose/cose: Recipient.Validate: nil Recipient")
	}
	if m.pendingHPKE != nil || m.hpkeAborted {
		return errors.New("cose/cose: Recipient.Validate: COSE-HPKE recipient has incomplete or aborted encryption")
	}
	if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
		return err
	}
	if m.protected != nil {
		if err := validateProtectedState(m.Protected, m.protected); err != nil {
			return err
		}
	}

	if m.hpkeLabels.EK != nil {
		if err := validateHPKEHeaderPlacement(m.Protected, m.Unprotected, m.hpkeLabels); err != nil {
			return err
		}
		enc, err := m.Unprotected.GetBytes(m.hpkeLabels.EK)
		if err != nil || len(enc) == 0 {
			return fmt.Errorf("cose/cose: Recipient.Validate: expected non-empty ek at label %v", m.hpkeLabels.EK)
		}
		return m.validateHPKEKeyEncryption()
	}
	// A decoded recipient with an out-of-band suite must be checked with
	// PrepareHPKECEKDecryption and the negotiated labels.
	if !m.Protected.Has(iana.HeaderParameterAlg) && !m.Unprotected.Has(iana.HeaderParameterAlg) {
		return errors.New(`cose/cose: Recipient.Validate: missing "alg" header parameter`)
	}

	// Only integer-registered algorithms have a known §8.5 class; private
	// text-string algorithms are accepted as long as "alg" is present.
	var alg int
	if m.Protected.Has(iana.HeaderParameterAlg) {
		alg, _ = m.Protected.GetInt(iana.HeaderParameterAlg)
	} else {
		alg, _ = m.Unprotected.GetInt(iana.HeaderParameterAlg)
	}

	switch recipientClass(alg) {
	case recipientClassDirect, recipientClassDirectKeyAgreement:
		// §8.5.1 / §8.5.4: the encrypted-key (ciphertext) field MUST be a
		// zero-length byte string and there MUST be no nested recipients.
		if len(m.Ciphertext) != 0 {
			return fmt.Errorf("cose/cose: Recipient.Validate: ciphertext MUST be empty for direct algorithm %d", alg)
		}
		if len(m.recipients) != 0 {
			return fmt.Errorf("cose/cose: Recipient.Validate: recipients MUST be absent for direct algorithm %d", alg)
		}

	case recipientClassKeyWrap, recipientClassKeyTransport:
		// §8.5.2 / §8.5.3: the protected bucket MUST be a zero-length byte string.
		if len(m.Protected) != 0 {
			return fmt.Errorf("cose/cose: Recipient.Validate: protected header MUST be empty for algorithm %d", alg)
		}
	}

	for _, r := range m.recipients {
		if err := r.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// MarshalCBOR implements the CBOR Marshaler interface for Recipient.
func (m *Recipient) MarshalCBOR() ([]byte, error) {
	mm0 := &recipientMessage0{
		Unprotected: m.Unprotected,
		Ciphertext:  m.Ciphertext,
	}
	switch {
	case m.hpkeLabels.EK != nil || m.pendingHPKE != nil || m.hpkeAborted:
		if err := m.Validate(); err != nil {
			return nil, err
		}
		mm0.Protected = m.protected
	case m.protected != nil && validateProtectedState(m.Protected, m.protected) == nil:
		mm0.Protected = m.protected
	}
	if mm0.Protected == nil {
		var err error
		if mm0.Protected, err = m.Protected.Bytes(); err != nil {
			return nil, err
		}
	}
	if mm0.Unprotected == nil {
		mm0.Unprotected = Headers{}
	}

	if len(m.recipients) == 0 {
		return key.MarshalCBOR(mm0)
	}

	mm := &recipientMessage{
		Protected:   mm0.Protected,
		Unprotected: mm0.Unprotected,
		Ciphertext:  mm0.Ciphertext,
		Recipients:  m.recipients,
	}

	return key.MarshalCBOR(mm)
}

// UnmarshalCBOR implements the CBOR Unmarshaler interface for Recipient.
func (m *Recipient) UnmarshalCBOR(data []byte) error {
	if m == nil {
		return errors.New("cose/cose: Recipient.UnmarshalCBOR: nil Recipient")
	}
	if len(data) == 0 {
		return errors.New("cose/cose: Recipient.UnmarshalCBOR: empty data")
	}

	var mm recipientMessage
	switch data[0] {
	case 0x83: // array(3)
		var leaf recipientMessage0
		if err := key.UnmarshalCBOR(data, &leaf); err != nil {
			return err
		}
		mm.Protected = leaf.Protected
		mm.Unprotected = leaf.Unprotected
		mm.Ciphertext = leaf.Ciphertext

	case 0x84:
		if err := key.UnmarshalCBOR(data, &mm); err != nil {
			return err
		}
		if len(mm.Recipients) == 0 {
			return errors.New("cose/cose: Recipient.UnmarshalCBOR: no recipients")
		}
		for _, r := range mm.Recipients {
			if r == nil {
				return errors.New("cose/cose: Recipient.UnmarshalCBOR: nil Recipient")
			}
			if len(r.recipients) > 0 {
				return errors.New("cose/cose: Recipient.UnmarshalCBOR: should not have nested recipients")
			}
		}

	default:
		return errors.New("cose/cose: Recipient.UnmarshalCBOR: invalid data")
	}

	protected, err := HeadersFromBytes(mm.Protected)
	if err != nil {
		return err
	}
	if err := checkHeaders(protected, mm.Unprotected); err != nil {
		return err
	}
	m.Protected = protected
	m.Unprotected = mm.Unprotected
	m.Ciphertext = mm.Ciphertext
	m.protected = mm.Protected
	m.recipients = mm.Recipients
	m.pendingHPKE = nil
	m.hpkeAborted = false
	m.hpkeLabels = HPKEHeaderLabels{}
	return nil
}

// Bytesify returns a CBOR-encoded byte slice.
// It returns nil if MarshalCBOR failed.
func (m *Recipient) Bytesify() []byte {
	b, _ := m.MarshalCBOR()
	return b
}

// HPKERecipientStructure builds the COSE-HPKE Recipient_structure (draft-27
// §3.3.2) for this recipient, preserving decoded protected-header wire bytes
// verbatim when present.
func (m *Recipient) HPKERecipientStructure(nextLayerAlg any, extraInfo []byte) (*HPKERecipientStructure, error) {
	if m == nil {
		return nil, errors.New("cose/cose: Recipient.HPKERecipientStructure: nil Recipient")
	}
	if _, err := normalizeNextLayerAlg(nextLayerAlg); err != nil {
		return nil, err
	}

	var protectedRaw []byte
	var err error
	if m.protected != nil {
		if err = validateProtectedState(m.Protected, m.protected); err != nil {
			return nil, err
		}
		protectedRaw = append([]byte(nil), m.protected...)
	} else {
		protectedRaw, err = m.Protected.Bytes()
		if err != nil {
			return nil, err
		}
	}

	return &HPKERecipientStructure{
		Protected:    protectedRaw,
		NextLayerAlg: nextLayerAlg,
		ExtraInfo:    append([]byte(nil), extraInfo...),
	}, nil
}

// PrepareHPKECEKEncryption prepares a Recipient for two-step / external
// COSE-HPKE Key Encryption (draft-ietf-cose-hpke-27 §3.3), returning the
// external AAD and encoded HPKERecipientStructure info.
func (m *Recipient) PrepareHPKECEKEncryption(
	labels HPKEHeaderLabels,
	alg int,
	hasAlg bool,
	kid []byte,
	pskID []byte,
	nextLayerAlg any,
	extraInfo []byte,
	externalData []byte,
) (HPKEContext, error) {
	if m == nil {
		return HPKEContext{}, errors.New("cose/cose: Recipient.PrepareHPKECEKEncryption: nil Recipient")
	}
	if len(m.recipients) > 0 {
		return HPKEContext{}, errors.New("cose/cose: COSE-HPKE recipient must not contain nested recipients")
	}
	if _, err := normalizeNextLayerAlg(nextLayerAlg); err != nil {
		return HPKEContext{}, err
	}
	normLabels, err := labels.normalized()
	if err != nil {
		return HPKEContext{}, err
	}

	protected := copyHeaders(nil, m.Protected)
	unprotected := copyHeaders(nil, m.Unprotected)
	protectedRaw, err := prepareHPKEHeaders(protected, unprotected, normLabels, alg, hasAlg, kid, true, pskID)
	if err != nil {
		return HPKEContext{}, err
	}

	info, err := (HPKERecipientStructure{
		NextLayerAlg: nextLayerAlg,
		Protected:    protectedRaw,
		ExtraInfo:    extraInfo,
	}).MarshalCBOR()
	if err != nil {
		return HPKEContext{}, err
	}

	pending, err := newPreparedHPKEHeaders(normLabels, unprotected, nil)
	if err != nil {
		return HPKEContext{}, err
	}

	m.Protected = copyHeaders(m.Protected, protected)
	m.Unprotected = copyHeaders(m.Unprotected, unprotected)
	delete(m.Unprotected, normLabels.EK)
	m.protected = protectedRaw
	m.Ciphertext = nil
	m.pendingHPKE = pending
	m.hpkeAborted = false

	aad := []byte{}
	if len(externalData) > 0 {
		aad = append([]byte(nil), externalData...)
	}
	var pskCopy []byte
	if pskID != nil {
		pskCopy = append([]byte(nil), pskID...)
	}
	return HPKEContext{AAD: aad, Info: info, PSKID: pskCopy}, nil
}

// SetHPKEEncryptedCEK attaches an externally produced COSE-HPKE encapsulated
// key (ek) and encrypted CEK ciphertext to this Recipient.
func (m *Recipient) SetHPKEEncryptedCEK(labels HPKEHeaderLabels, enc, ciphertext []byte) error {
	if m == nil {
		return errors.New("cose/cose: Recipient.SetHPKEEncryptedCEK: nil Recipient")
	}
	if m.hpkeAborted {
		return errors.New("cose/cose: Recipient.SetHPKEEncryptedCEK: aborted COSE-HPKE encryption; call PrepareHPKECEKEncryption first")
	}
	if len(m.recipients) > 0 {
		return errors.New("cose/cose: COSE-HPKE recipient must not contain nested recipients")
	}
	normLabels, err := labels.normalized()
	if err != nil {
		return err
	}
	if err := (HPKESealed{Enc: enc, Ciphertext: ciphertext}).Validate(); err != nil {
		return err
	}

	if m.pendingHPKE != nil {
		if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
			return err
		}
		if err := validateHPKEHeaderPlacement(m.Protected, m.Unprotected, normLabels); err != nil {
			return err
		}
		if err := validateProtectedState(m.Protected, m.protected); err != nil {
			return err
		}
		if err := m.pendingHPKE.check(normLabels, m.Unprotected, nil, false); err != nil {
			return err
		}
		if m.Unprotected == nil {
			m.Unprotected = Headers{}
		}
		m.Unprotected[normLabels.EK] = append([]byte(nil), enc...)
		m.Ciphertext = append([]byte(nil), ciphertext...)
		m.hpkeLabels = normLabels
		m.pendingHPKE = nil
		return nil
	}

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
	if m.protected != nil {
		if err := validateProtectedState(m.Protected, m.protected); err != nil {
			return err
		}
	} else {
		protectedRaw, err := m.Protected.Bytes()
		if err != nil {
			return err
		}
		m.protected = protectedRaw
	}

	m.Unprotected[normLabels.EK] = append([]byte(nil), enc...)
	m.Ciphertext = append([]byte(nil), ciphertext...)
	m.hpkeLabels = normLabels
	return nil
}

// EncryptCEKHPKE encrypts a Content Encryption Key (CEK) into this Recipient
// using COSE-HPKE Key Encryption (draft-ietf-cose-hpke-27 §3.3).
func (m *Recipient) EncryptCEKHPKE(sealer HPKESealer, cek []byte, nextLayerAlg any, extraInfo, externalData []byte) error {
	if m == nil {
		return errors.New("cose/cose: Recipient.EncryptCEKHPKE: nil Recipient")
	}
	if sealer == nil {
		return errors.New("cose/cose: Recipient.EncryptCEKHPKE: nil HPKESealer")
	}
	if len(cek) == 0 {
		return errors.New("cose/cose: Recipient.EncryptCEKHPKE: cek must not be empty")
	}

	labels := sealer.HeaderLabels()
	alg, hasAlg := sealer.Alg()
	ctx, err := m.PrepareHPKECEKEncryption(labels, alg, hasAlg, sealer.Kid(), sealer.PSKID(), nextLayerAlg, extraInfo, externalData)
	if err != nil {
		return err
	}

	sealed, err := sealer.Seal(cek, ctx.AAD, ctx.Info)
	if err != nil {
		m.pendingHPKE = nil
		m.hpkeAborted = true
		m.Ciphertext = nil
		return err
	}
	if err := sealed.Validate(); err != nil {
		m.pendingHPKE = nil
		m.hpkeAborted = true
		m.Ciphertext = nil
		return err
	}

	m.hpkeLabels = m.pendingHPKE.labels
	m.Unprotected[m.hpkeLabels.EK] = append([]byte(nil), sealed.Enc...)
	m.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	m.pendingHPKE = nil
	m.hpkeAborted = false
	return nil
}

// PrepareHPKECEKDecryption validates a COSE-HPKE Recipient and returns the
// AAD, Recipient_structure info, encapsulated key, and optional PSK identifier
// for external CEK decryption.
func (m *Recipient) PrepareHPKECEKDecryption(
	labels HPKEHeaderLabels,
	alg int,
	hasAlg bool,
	pskID []byte,
	nextLayerAlg any,
	extraInfo []byte,
	externalData []byte,
	understoodCrit ...any,
) (HPKEDecryptContext, error) {
	if m == nil {
		return HPKEDecryptContext{}, errors.New("cose/cose: Recipient.PrepareHPKECEKDecryption: nil Recipient")
	}
	if m.pendingHPKE != nil || m.hpkeAborted {
		return HPKEDecryptContext{}, errors.New("cose/cose: Recipient.PrepareHPKECEKDecryption: COSE-HPKE recipient has incomplete or aborted encryption")
	}
	if err := m.validateHPKEKeyEncryption(); err != nil {
		return HPKEDecryptContext{}, err
	}
	if m.protected != nil {
		if err := validateProtectedState(m.Protected, m.protected); err != nil {
			return HPKEDecryptContext{}, err
		}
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

	recStruct, err := m.HPKERecipientStructure(nextLayerAlg, extraInfo)
	if err != nil {
		return HPKEDecryptContext{}, err
	}
	info, err := recStruct.MarshalCBOR()
	if err != nil {
		return HPKEDecryptContext{}, err
	}

	aad := []byte{}
	if len(externalData) > 0 {
		aad = append([]byte(nil), externalData...)
	}
	return HPKEDecryptContext{
		AAD:        aad,
		Info:       info,
		Enc:        enc,
		PSKID:      extractedPSKID,
		Ciphertext: m.Ciphertext,
	}, nil
}

// DecryptCEKHPKE decrypts the encrypted Content Encryption Key (CEK) stored in
// this Recipient using an HPKEOpener.
func (m *Recipient) DecryptCEKHPKE(opener HPKEOpener, nextLayerAlg any, extraInfo, externalData []byte) ([]byte, error) {
	if m == nil {
		return nil, errors.New("cose/cose: Recipient.DecryptCEKHPKE: nil Recipient")
	}
	if opener == nil {
		return nil, errors.New("cose/cose: Recipient.DecryptCEKHPKE: nil HPKEOpener")
	}

	alg, hasAlg := opener.Alg()
	ctx, err := m.PrepareHPKECEKDecryption(
		opener.HeaderLabels(),
		alg,
		hasAlg,
		opener.PSKID(),
		nextLayerAlg,
		extraInfo,
		externalData,
		opener.UnderstoodCriticalHeaders()...,
	)
	if err != nil {
		return nil, err
	}
	if err := checkHPKEKid(m.Protected, m.Unprotected, opener.Kid()); err != nil {
		return nil, err
	}

	cek, err := opener.Open(ctx.Enc, ctx.Ciphertext, ctx.AAD, ctx.Info)
	if err != nil {
		return nil, fmt.Errorf("cose/cose: Recipient.DecryptCEKHPKE: %w", err)
	}
	if len(cek) == 0 {
		return nil, errors.New("cose/cose: Recipient.DecryptCEKHPKE: cek must not be empty")
	}
	return cek, nil
}

func (m *Recipient) validateHPKEKeyEncryption() error {
	if len(m.Ciphertext) == 0 {
		return errors.New("cose/cose: COSE-HPKE recipient requires non-empty encrypted CEK ciphertext")
	}
	if len(m.recipients) > 0 {
		return errors.New("cose/cose: COSE-HPKE recipient must not contain nested recipients")
	}
	return nil
}

// recipientMessage represents a COSE_recipient structure to encode and decode.
type recipientMessage struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected Headers
	Ciphertext  []byte // can be nil
	Recipients  []*Recipient
}

// recipientMessage0 represents a COSE_recipient structure without sub recipients to encode and decode.
type recipientMessage0 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected Headers
	Ciphertext  []byte // can be nil
}
