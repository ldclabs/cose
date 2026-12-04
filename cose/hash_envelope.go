// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package cose

import (
	"errors"
	"fmt"
	"math"
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

// HashEnvelope represents RFC 9995 COSE Hash Envelope metadata carried in the
// protected header bucket of a COSE_Sign1, COSE_Sign, COSE_Mac0, or COSE_Mac
// message.
//
// Labels:
//   - 258 (payload hash alg): required recognized COSE hash algorithm ID
//   - 259 (payload preimage content type): optional uint16 CoAP Content-Format or media-type string
//   - 260 (payload location): optional non-empty URI/string hint
//
// Per RFC 9995 §3.1, content type (label 3) MUST NOT be present in either
// header bucket when Hash Envelope metadata is used.
type HashEnvelope struct {
	PayloadHashAlg      int
	PreimageContentType any
	PayloadLocation     string
}

// IsRecognizedHashAlg returns true if alg is an IANA-registered COSE hash or
// XOF algorithm identifier suitable for RFC 9995 payload hashing.
func IsRecognizedHashAlg(alg int) bool {
	switch alg {
	case iana.AlgorithmSHA_1,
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
		iana.AlgorithmKT256:
		return true
	default:
		return false
	}
}

// NewHashEnvelope constructs a HashEnvelope with a recognized COSE hash
// algorithm identifier.
func NewHashEnvelope(hashAlg int) (*HashEnvelope, error) {
	if !IsRecognizedHashAlg(hashAlg) {
		return nil, fmt.Errorf("cose/cose: NewHashEnvelope: unrecognized COSE hash algorithm %d", hashAlg)
	}
	return &HashEnvelope{PayloadHashAlg: hashAlg}, nil
}

// WithPreimageContentType validates and sets the optional payload preimage
// content type (protected header 259): either a uint16 CoAP Content-Format
// (integer in 0..=65535) or an RFC 9110 media-type string.
func (e *HashEnvelope) WithPreimageContentType(contentType any) (*HashEnvelope, error) {
	if e == nil {
		return nil, errors.New("cose/cose: HashEnvelope.WithPreimageContentType: nil HashEnvelope")
	}
	norm, err := normalizePreimageContentType(contentType)
	if err != nil {
		return nil, err
	}
	e.PreimageContentType = norm
	return e, nil
}

// WithPayloadLocation validates and sets the optional payload location hint
// (protected header 260).
func (e *HashEnvelope) WithPayloadLocation(location string) (*HashEnvelope, error) {
	if e == nil {
		return nil, errors.New("cose/cose: HashEnvelope.WithPayloadLocation: nil HashEnvelope")
	}
	if err := validatePayloadLocation(location); err != nil {
		return nil, err
	}
	e.PayloadLocation = location
	return e, nil
}

// Validate checks that all fields on e satisfy RFC 9995 constraints.
func (e *HashEnvelope) Validate() error {
	if e == nil {
		return errors.New("cose/cose: HashEnvelope.Validate: nil HashEnvelope")
	}
	if !IsRecognizedHashAlg(e.PayloadHashAlg) {
		return fmt.Errorf("cose/cose: HashEnvelope.Validate: unrecognized COSE hash algorithm %d", e.PayloadHashAlg)
	}
	if e.PreimageContentType != nil {
		if _, err := normalizePreimageContentType(e.PreimageContentType); err != nil {
			return err
		}
	}
	if e.PayloadLocation != "" {
		if err := validatePayloadLocation(e.PayloadLocation); err != nil {
			return err
		}
	}
	return nil
}

// ApplyToProtected validates and atomically writes Hash Envelope metadata into
// protected, clearing omitted optional parameters (259 and 260). It refuses to
// clear an optional parameter listed in protected "crit", rejects Hash Envelope
// parameters in unprotected, and rejects content type (label 3) in either bucket.
func (e *HashEnvelope) ApplyToProtected(protected, unprotected Headers) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if protected == nil {
		return errors.New("cose/cose: HashEnvelope.ApplyToProtected: nil protected Headers")
	}
	if err := checkHashEnvelopeConflictHeaders(protected, unprotected); err != nil {
		return err
	}

	var normContentType any
	if e.PreimageContentType != nil {
		var err error
		normContentType, err = normalizePreimageContentType(e.PreimageContentType)
		if err != nil {
			return err
		}
	}

	// Refuse to remove optional metadata if protected "crit" marks it critical.
	if protected.Has(iana.HeaderParameterCrit) {
		crit, ok := normalizeCrit(protected.Get(iana.HeaderParameterCrit))
		if !ok {
			return errors.New(`cose/cose: HashEnvelope.ApplyToProtected: "crit" header parameter MUST be an array of int / tstr labels`)
		}
		for _, label := range crit {
			if label == iana.HeaderParameterPreimageContentType && normContentType == nil {
				return errors.New("cose/cose: HashEnvelope.ApplyToProtected: cannot omit payload preimage content type (259) while listed in crit")
			}
			if label == iana.HeaderParameterPayloadLocation && e.PayloadLocation == "" {
				return errors.New("cose/cose: HashEnvelope.ApplyToProtected: cannot omit payload location (260) while listed in crit")
			}
		}
	}

	// Snapshot prior state for rollback if final header validation fails.
	prevAlg, hadAlg := protected[iana.HeaderParameterPayloadHashAlg]
	prevCT, hadCT := protected[iana.HeaderParameterPreimageContentType]
	prevLoc, hadLoc := protected[iana.HeaderParameterPayloadLocation]

	protected[iana.HeaderParameterPayloadHashAlg] = e.PayloadHashAlg
	if normContentType != nil {
		protected[iana.HeaderParameterPreimageContentType] = normContentType
	} else {
		delete(protected, iana.HeaderParameterPreimageContentType)
	}
	if e.PayloadLocation != "" {
		protected[iana.HeaderParameterPayloadLocation] = e.PayloadLocation
	} else {
		delete(protected, iana.HeaderParameterPayloadLocation)
	}

	if err := checkHeaders(protected, unprotected); err != nil {
		restoreHeader(protected, iana.HeaderParameterPayloadHashAlg, prevAlg, hadAlg)
		restoreHeader(protected, iana.HeaderParameterPreimageContentType, prevCT, hadCT)
		restoreHeader(protected, iana.HeaderParameterPayloadLocation, prevLoc, hadLoc)
		return err
	}
	return nil
}

// HashEnvelopeFromHeaders extracts and validates RFC 9995 Hash Envelope
// metadata from a message's protected and unprotected headers.
func HashEnvelopeFromHeaders(protected, unprotected Headers) (*HashEnvelope, error) {
	if err := checkHeaders(protected, unprotected); err != nil {
		return nil, err
	}
	if err := checkHashEnvelopeConflictHeaders(protected, unprotected); err != nil {
		return nil, err
	}
	if !protected.Has(iana.HeaderParameterPayloadHashAlg) {
		return nil, errors.New("cose/cose: HashEnvelopeFromHeaders: missing protected payload hash alg (258)")
	}

	hashAlg, err := protected.GetInt(iana.HeaderParameterPayloadHashAlg)
	if err != nil {
		return nil, fmt.Errorf("cose/cose: HashEnvelopeFromHeaders: invalid payload hash alg (258), %w", err)
	}
	env, err := NewHashEnvelope(hashAlg)
	if err != nil {
		return nil, err
	}

	if protected.Has(iana.HeaderParameterPreimageContentType) {
		ct, err := normalizePreimageContentType(protected.Get(iana.HeaderParameterPreimageContentType))
		if err != nil {
			return nil, fmt.Errorf("cose/cose: HashEnvelopeFromHeaders: %w", err)
		}
		env.PreimageContentType = ct
	}

	if protected.Has(iana.HeaderParameterPayloadLocation) {
		loc, err := protected.GetString(iana.HeaderParameterPayloadLocation)
		if err != nil {
			return nil, fmt.Errorf("cose/cose: HashEnvelopeFromHeaders: invalid payload location (260), %w", err)
		}
		if err := validatePayloadLocation(loc); err != nil {
			return nil, err
		}
		env.PayloadLocation = loc
	}

	return env, nil
}

func checkHashEnvelopeConflictHeaders(protected, unprotected Headers) error {
	if unprotected.Has(iana.HeaderParameterPayloadHashAlg) {
		return errors.New("cose/cose: HashEnvelope: payload hash alg (258) MUST be protected")
	}
	if unprotected.Has(iana.HeaderParameterPreimageContentType) {
		return errors.New("cose/cose: HashEnvelope: payload preimage content type (259) MUST be protected")
	}
	if unprotected.Has(iana.HeaderParameterPayloadLocation) {
		return errors.New("cose/cose: HashEnvelope: payload location (260) MUST be protected")
	}
	if protected.Has(iana.HeaderParameterContentType) || unprotected.Has(iana.HeaderParameterContentType) {
		return errors.New("cose/cose: HashEnvelope: content type (3) MUST NOT be present in a Hash Envelope (RFC 9995 §3.1)")
	}
	return nil
}

func normalizePreimageContentType(v any) (any, error) {
	if s, ok := v.(string); ok {
		if err := validateMediaType(s); err != nil {
			return nil, err
		}
		return s, nil
	}
	n, err := key.ToInt(v)
	if err != nil {
		return nil, fmt.Errorf("cose/cose: HashEnvelope: preimage content type (259) must be uint16 or media-type string, %w", err)
	}
	if n < 0 || n > math.MaxUint16 {
		return nil, fmt.Errorf("cose/cose: HashEnvelope: CoAP Content-Format must be in 0..=65535, got %d", n)
	}
	return n, nil
}

func validatePayloadLocation(location string) error {
	if location == "" {
		return errors.New("cose/cose: HashEnvelope: payload location (260) must not be empty")
	}
	if !utf8.ValidString(location) {
		return errors.New("cose/cose: HashEnvelope: payload location (260) must be valid UTF-8")
	}
	return nil
}

func validateMediaType(s string) error {
	if s == "" || !utf8.ValidString(s) {
		return errors.New("cose/cose: HashEnvelope: invalid preimage media type")
	}
	if strings.TrimSpace(s) != s {
		return errors.New("cose/cose: HashEnvelope: preimage media type must not have leading or trailing whitespace")
	}
	mediaType, _, err := mime.ParseMediaType(s)
	if err != nil {
		return fmt.Errorf("cose/cose: HashEnvelope: invalid preimage media type %q: %w", s, err)
	}
	parts := strings.Split(mediaType, "/")
	if len(parts) != 2 || !isHTTPToken(parts[0]) || !isHTTPToken(parts[1]) {
		return fmt.Errorf("cose/cose: HashEnvelope: invalid preimage media type %q", s)
	}
	return nil
}

// isHTTPToken checks RFC 9110 §5.6.2 token syntax.
func isHTTPToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isSpecial := strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isAlpha && !isDigit && !isSpecial {
			return false
		}
	}
	return true
}

func restoreHeader(h Headers, label, prev any, had bool) {
	if had {
		h[label] = prev
	} else {
		delete(h, label)
	}
}
