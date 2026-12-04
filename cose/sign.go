// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

// SignMessage represents a COSE_Sign object.
//
// Reference https://datatracker.ietf.org/doc/html/rfc9052#name-signing-with-one-or-more-si
type SignMessage[T any] struct {
	// protected header parameters: iana.HeaderParameterCrit.
	Protected Headers
	// Other header parameters.
	Unprotected Headers
	// If payload is []byte or cbor.RawMessage,
	// it will not be encoded/decoded by key.MarshalCBOR/key.UnmarshalCBOR.
	Payload T

	mm       *signMessage
	detached bool
}

// VerifySignMessage verifies and decodes a COSE_Sign format with some Verifiers and returns a *SignMessage.
// `externalData` should be the same as the one used when signing.
func VerifySignMessage[T any](verifiers key.Verifiers, coseData, externalData []byte) (*SignMessage[T], error) {
	m := &SignMessage[T]{}
	if err := m.UnmarshalCBOR(coseData); err != nil {
		return nil, err
	}
	if err := m.Verify(verifiers, externalData); err != nil {
		return nil, err
	}
	return m, nil
}

// SignAndEncode signs and encodes a COSE_Sign message with some Signers.
// `externalData` can be nil. https://datatracker.ietf.org/doc/html/rfc9052#name-externally-supplied-data
func (m *SignMessage[T]) SignAndEncode(signers key.Signers, externalData []byte) ([]byte, error) {
	if err := m.WithSign(signers, externalData); err != nil {
		return nil, err
	}

	return m.MarshalCBOR()
}

// Signature represents a COSE_Signature object.
type Signature struct {
	Protected   Headers
	Unprotected Headers
	Signature   []byte

	protected []byte
	toSign    []byte
}

// WithSign signs a COSE_Sign message with some Signers.
// `externalData` can be nil. https://datatracker.ietf.org/doc/html/rfc9052#name-externally-supplied-data
func (m *SignMessage[T]) WithSign(signers key.Signers, externalData []byte) error {
	if len(signers) == 0 {
		return errors.New("cose/cose: SignMessage.WithSign: no signers")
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

	mm := &signMessage{
		Protected:   []byte{},
		Unprotected: m.Unprotected,
		Signatures:  make([]*Signature, 0, len(signers)),
	}

	var err error
	if mm.Protected, err = m.Protected.Bytes(); err != nil {
		return err
	}

	switch v := any(m.Payload).(type) {
	case []byte:
		mm.Payload = v
	case cbor.RawMessage:
		mm.Payload = v
	default:
		if mm.Payload, err = key.MarshalCBOR(m.Payload); err != nil {
			return err
		}
	}

	for _, signer := range signers {
		sig := &Signature{
			Protected:   defaultProtectedHeaders(signer.Key(), nil),
			Unprotected: Headers{},
		}
		if kid := signer.Key().Kid(); len(kid) > 0 {
			sig.Unprotected[iana.HeaderParameterKid] = kid
		}

		protected, _ := sig.Protected.Bytes()
		sig.protected = protected
		sig.toSign = mm.toSign(protected, externalData)
		if sig.Signature, err = signer.Sign(sig.toSign); err != nil {
			return err
		}
		mm.Signatures = append(mm.Signatures, sig)
	}

	m.mm = mm
	return nil
}

// Verify verifies a COSE_Sign message with some Verifiers.
// It should call `SignMessage.UnmarshalCBOR` before calling this method.
// `externalData` should be the same as the one used when signing.
func (m *SignMessage[T]) Verify(verifiers key.Verifiers, externalData []byte) error {
	if len(verifiers) == 0 {
		return errors.New("cose/cose: SignMessage.Verify: no verifiers")
	}

	if m.mm == nil || m.mm.Signatures == nil {
		return errors.New("cose/cose: SignMessage.Verify: should call SignMessage.UnmarshalCBOR")
	}

	if len(m.mm.Signatures) == 0 {
		return errors.New("cose/cose: SignMessage.Verify: no signatures")
	}
	if err := checkReceivedHeaders(m.Protected, m.Unprotected, m.mm.Protected); err != nil {
		return err
	}

	var err error
	for _, sig := range m.mm.Signatures {
		if err = checkHeaders(sig.Protected, sig.Unprotected); err != nil {
			return err
		}
		kid := sig.Kid()
		verifier := verifiers.Lookup(kid)
		if verifier == nil {
			return fmt.Errorf("cose/cose: SignMessage.Verify: no verifier for kid h'%s'", kid.String())
		}
		if err := checkKeyAlg(sig.Protected, sig.Unprotected, verifier.Key(), "verifier"); err != nil {
			return fmt.Errorf("cose/cose: SignMessage.Verify: %w", err)
		}

		protected := sig.protected
		if protected == nil {
			protected, err = sig.Protected.Bytes()
			if err != nil {
				return err
			}
		} else if err := validateProtectedState(sig.Protected, protected); err != nil {
			return err
		}
		sig.toSign = m.mm.toSign(protected, externalData)
		if err = verifier.Verify(sig.toSign, sig.Signature); err != nil {
			return err
		}
	}

	return decodePayload(m.mm.Payload, &m.Payload)
}

// HashEnvelope extracts and validates RFC 9995 COSE Hash Envelope metadata
// from the message headers.
func (m *SignMessage[T]) HashEnvelope() (*HashEnvelope, error) {
	if m == nil {
		return nil, errors.New("cose/cose: SignMessage.HashEnvelope: nil SignMessage")
	}
	if m.mm != nil {
		if err := validateProtectedState(m.Protected, m.mm.Protected); err != nil {
			return nil, err
		}
	}
	return HashEnvelopeFromHeaders(m.Protected, m.Unprotected)
}

// signMessage represents a COSE_Sign structure to encode and decode.
type signMessage struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected Headers
	Payload     []byte // can be nil
	Signatures  []*Signature
}

func (mm *signMessage) toSign(sign_protected, external_aad []byte) []byte {
	if external_aad == nil {
		external_aad = []byte{}
	}
	// Sig_structure https://datatracker.ietf.org/doc/html/rfc9052#name-signing-and-verification-pr
	return key.MustMarshalCBOR([]any{
		"Signature",    // context
		mm.Protected,   // body_protected
		sign_protected, // sign_protected
		external_aad,   // external_aad
		mm.Payload,     // payload
	})
}

// MarshalCBOR implements the CBOR Marshaler interface for SignMessage.
// It should call `SignMessage.WithSign` before calling this method.
func (m *SignMessage[T]) MarshalCBOR() ([]byte, error) {
	if m.mm == nil || m.mm.Signatures == nil {
		return nil, errors.New("cose/cose: SignMessage.MarshalCBOR: should call SignMessage.WithSign")
	}

	content := m.mm
	if m.detached {
		cp := *m.mm
		cp.Payload = nil
		content = &cp
	}

	return key.MarshalCBOR(cbor.Tag{
		Number:  iana.CBORTagCOSESign,
		Content: content,
	})
}

// UnmarshalCBOR implements the CBOR Unmarshaler interface for SignMessage.
func (m *SignMessage[T]) UnmarshalCBOR(data []byte) error {
	if m == nil {
		return errors.New("cose/cose: SignMessage.UnmarshalCBOR: nil SignMessage")
	}

	if bytes.HasPrefix(data, cwtPrefix) {
		data = data[2:]
	}

	if bytes.HasPrefix(data, signMessagePrefix) {
		data = data[2:]
	}

	var err error
	mm := &signMessage{}
	if err = key.UnmarshalCBOR(data, mm); err != nil {
		return err
	}

	// COSE_Sign is defined as "signatures : [+ COSE_Signature]" (RFC 9052 §4.1),
	// i.e. the array MUST contain at least one signature.
	if len(mm.Signatures) == 0 {
		return errors.New("cose/cose: SignMessage.UnmarshalCBOR: no signatures")
	}
	for _, s := range mm.Signatures {
		if s == nil {
			return errors.New("cose/cose: SignMessage.UnmarshalCBOR: nil Signature")
		}
	}

	if m.Protected, mm.Protected, err = protectedHeadersFromBytes(mm.Protected); err != nil {
		return err
	}

	setRawPayload(mm.Payload, &m.Payload)

	m.Unprotected = mm.Unprotected
	if err = checkHeaders(m.Protected, m.Unprotected); err != nil {
		return err
	}

	m.mm = mm
	return nil
}

// signatureMessage represents a COSE_Signature structure to encode and decode.
type signatureMessage struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected Headers
	Signature   []byte
}

// MarshalCBOR implements the CBOR Marshaler interface for Signature.
func (s *Signature) MarshalCBOR() ([]byte, error) {
	if s == nil {
		return nil, errors.New("cose/cose: Signature.MarshalCBOR: nil Signature")
	}
	if s.Signature == nil {
		return nil, errors.New("cose/cose: Signature.MarshalCBOR: should call SignMessage.WithSign")
	}
	sm := &signatureMessage{
		Unprotected: s.Unprotected,
		Signature:   s.Signature,
	}

	var err error
	if sm.Protected, err = s.Protected.Bytes(); err != nil {
		return nil, err
	}

	return key.MarshalCBOR(sm)
}

// UnmarshalCBOR implements the CBOR Unmarshaler interface for Signature.
func (s *Signature) UnmarshalCBOR(data []byte) error {
	if s == nil {
		return errors.New("cose/cose: Signature.UnmarshalCBOR: nil Signature")
	}

	var err error
	sm := &signatureMessage{}
	if err = key.UnmarshalCBOR(data, sm); err != nil {
		return err
	}

	if s.Protected, s.protected, err = protectedHeadersFromBytes(sm.Protected); err != nil {
		return err
	}

	s.Unprotected = sm.Unprotected
	if err = checkHeaders(s.Protected, s.Unprotected); err != nil {
		return err
	}

	s.Signature = sm.Signature
	return nil
}

// Kid returns the kid of the Signature which key signed.
// If the SignMessage is not signed, it returns nil.
func (s *Signature) Kid() key.ByteStr {
	if s == nil {
		return nil
	}

	kid, _ := key.CoseMap(s.Unprotected).GetBytes(iana.HeaderParameterKid)
	return kid
}

// Bytesify returns a CBOR-encoded byte slice.
// It returns nil if MarshalCBOR failed.
func (m *SignMessage[T]) Bytesify() []byte {
	b, _ := m.MarshalCBOR()
	return b
}

// Signatures returns the signatures of the SignMessage.
// If the SignMessage is not signed, it returns nil.
func (m *SignMessage[t]) Signatures() []*Signature {
	if m.mm == nil {
		return nil
	}
	return m.mm.Signatures
}
