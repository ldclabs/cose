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

// MacMessage represents a COSE_Mac object.
//
// Reference https://datatracker.ietf.org/doc/html/rfc9052#name-maced-message-with-recipien.
type MacMessage[T any] struct {
	// protected header parameters: iana.HeaderParameterAlg, iana.HeaderParameterCrit.
	Protected Headers
	// Other header parameters.
	Unprotected Headers
	// If payload is []byte or cbor.RawMessage,
	// it will not be encoded/decoded by key.MarshalCBOR/key.UnmarshalCBOR.
	Payload T

	recipients []*Recipient
	mm         *macMessage
	toMac      []byte
	detached   bool
}

// VerifyMacMessage verifies and decodes a COSE_Mac object with a MACer and returns a *MacMessage.
// `externalData` should be the same as the one used when computing.
func VerifyMacMessage[T any](macer key.MACer, coseData, externalData []byte) (*MacMessage[T], error) {
	m := &MacMessage[T]{}
	if err := m.UnmarshalCBOR(coseData); err != nil {
		return nil, err
	}
	if err := m.Verify(macer, externalData); err != nil {
		return nil, err
	}
	return m, nil
}

// ComputeAndEncode computes and encodes a COSE_Mac object with a MACer.
// `externalData` can be nil. https://datatracker.ietf.org/doc/html/rfc9052#name-externally-supplied-data.
func (m *MacMessage[T]) ComputeAndEncode(macer key.MACer, externalData []byte) ([]byte, error) {
	if err := m.Compute(macer, externalData); err != nil {
		return nil, err
	}
	return m.MarshalCBOR()
}

// AddRecipient add a Recipient to the COSE_Mac object.
func (m *MacMessage[T]) AddRecipient(recipient *Recipient) error {
	if recipient == nil {
		return errors.New("cose/cose: MacMessage.AddRecipient: nil Recipient")
	}

	if recipient.context != "" {
		return fmt.Errorf("cose/cose: MacMessage.AddRecipient: should not have %q context",
			recipient.context)
	}
	recipient.context = "Mac_Recipient"
	m.recipients = append(m.recipients, recipient)
	return nil
}

// Recipients returns recipients in the COSE_Mac message
func (m *MacMessage[T]) Recipients() []*Recipient {
	return m.recipients
}

// Compute computes a COSE_Mac object' MAC with a MACer.
// `externalData` can be nil. https://datatracker.ietf.org/doc/html/rfc9052#name-externally-supplied-data.
func (m *MacMessage[T]) Compute(macer key.MACer, externalData []byte) error {
	if m.Protected == nil {
		m.Protected = Headers{}

		if alg := macer.Key().Alg(); alg != iana.AlgorithmReserved {
			m.Protected[iana.HeaderParameterAlg] = alg
		}
	} else if m.Protected.Has(iana.HeaderParameterAlg) {
		alg, _ := m.Protected.GetInt(iana.HeaderParameterAlg)
		if alg != int(macer.Key().Alg()) {
			return fmt.Errorf("cose/cose: MacMessage.Compute: macer'alg mismatch, expected %d, got %d",
				alg, macer.Key().Alg())
		}
	}

	if m.Unprotected == nil {
		m.Unprotected = Headers{}

		if kid := macer.Key().Kid(); len(kid) > 0 {
			m.Unprotected[iana.HeaderParameterKid] = kid
		}
	}
	if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
		return err
	}

	mm := &macMessage{
		Unprotected: m.Unprotected,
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
		mm.Payload, err = key.MarshalCBOR(m.Payload)
		if err != nil {
			return err
		}
	}

	m.toMac = mm.toMac(externalData)

	if mm.Tag, err = macer.MACCreate(m.toMac); err == nil {
		m.mm = mm
	}
	return err
}

// Verify verifies a COSE_Mac object' MAC with a MACer.
// It should call `MacMessage.UnmarshalCBOR` before calling this method.
// `externalData` should be the same as the one used when computing.
func (m *MacMessage[T]) Verify(macer key.MACer, externalData []byte) error {
	if m.mm == nil || m.mm.Tag == nil {
		return errors.New("cose/cose: MacMessage.Verify: should call MacMessage.UnmarshalCBOR")
	}
	if err := checkHeaders(m.Protected, m.Unprotected); err != nil {
		return err
	}

	if alg, ok, err := headerAlg(m.Protected, m.Unprotected); err != nil {
		return fmt.Errorf("cose/cose: MacMessage.Verify: invalid alg header, %w", err)
	} else if ok && alg != int(macer.Key().Alg()) {
		return fmt.Errorf("cose/cose: MacMessage.Verify: macer'alg mismatch, expected %d, got %d",
			alg, macer.Key().Alg())
	}

	m.toMac = m.mm.toMac(externalData)
	if err := macer.MACVerify(m.toMac, m.mm.Tag); err != nil {
		return err
	}
	return decodePayload(m.mm.Payload, &m.Payload)
}

// HashEnvelope extracts and validates RFC 9995 COSE Hash Envelope metadata
// from the message headers.
func (m *MacMessage[T]) HashEnvelope() (*HashEnvelope, error) {
	if m == nil {
		return nil, errors.New("cose/cose: MacMessage.HashEnvelope: nil MacMessage")
	}
	return HashEnvelopeFromHeaders(m.Protected, m.Unprotected)
}

// macMessage represents a COSE_Mac structure to encode and decode.
type macMessage struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected Headers
	Payload     []byte // can be nil
	Tag         []byte
	Recipients  []*Recipient
}

func (mm *macMessage) toMac(external_aad []byte) []byte {
	if external_aad == nil {
		external_aad = []byte{}
	}
	// MAC_structure https://datatracker.ietf.org/doc/html/rfc9052#name-how-to-compute-and-verify-a
	return key.MustMarshalCBOR([]any{
		"MAC",        // context
		mm.Protected, // body_protected
		external_aad, // external_aad
		mm.Payload,   // payload
	})
}

// MarshalCBOR implements the CBOR Marshaler interface for MacMessage.
// It should call `MacMessage.WithSign` before calling this method.
func (m *MacMessage[T]) MarshalCBOR() ([]byte, error) {
	if m.mm == nil || m.mm.Tag == nil {
		return nil, errors.New("cose/cose: MacMessage.MarshalCBOR: should call MacMessage.Compute")
	}

	if len(m.recipients) == 0 {
		return nil, errors.New("cose/cose: MacMessage.MarshalCBOR: no recipients")
	}

	m.mm.Recipients = m.recipients

	content := m.mm
	if m.detached {
		cp := *m.mm
		cp.Payload = nil
		content = &cp
	}

	return key.MarshalCBOR(cbor.Tag{
		Number:  iana.CBORTagCOSEMac,
		Content: content,
	})
}

// UnmarshalCBOR implements the CBOR Unmarshaler interface for MacMessage.
func (m *MacMessage[T]) UnmarshalCBOR(data []byte) error {
	if m == nil {
		return errors.New("cose/cose: MacMessage.UnmarshalCBOR: nil MacMessage")
	}

	if bytes.HasPrefix(data, cwtPrefix) {
		data = data[2:]
	}

	// support untagged message
	if bytes.HasPrefix(data, macMessagePrefix) {
		data = data[2:]
	}

	var err error
	mm := &macMessage{}
	if err = key.UnmarshalCBOR(data, mm); err != nil {
		return err
	}

	if len(mm.Recipients) == 0 {
		return errors.New("cose/cose: MacMessage.UnmarshalCBOR: no recipients")
	}
	for _, r := range mm.Recipients {
		if r == nil {
			return errors.New("cose/cose: MacMessage.UnmarshalCBOR: nil Recipient")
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

	m.recipients = mm.Recipients
	m.mm = mm
	return nil
}

// Bytesify returns a CBOR-encoded byte slice.
// It returns nil if MarshalCBOR failed.
func (m *MacMessage[T]) Bytesify() []byte {
	b, _ := m.MarshalCBOR()
	return b
}

// Tag returns the MAC tag of the MacMessage.
// If the MAC is not computed, it returns nil.
func (m *MacMessage[T]) Tag() []byte {
	if m.mm == nil {
		return nil
	}
	return m.mm.Tag
}
