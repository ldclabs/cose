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

// HPKERecipientContext is the COSE-HPKE Recipient_structure context string
// (draft-ietf-cose-hpke-27 §3.3.1).
const HPKERecipientContext = "HPKE Recipient"

var hpkeCoreDetEncMode, _ = cbor.CoreDetEncOptions().EncMode()

// CanBeHPKELabel reports whether label may be used as a negotiated COSE-HPKE
// ek or psk_id header parameter. It rejects the reserved label 0 and all
// IANA-registered non-HPKE COSE header parameters and header algorithm
// parameters, while allowing unassigned draft labels (such as -4 / -5 from
// draft-ietf-cose-hpke-27) and private-use integer or non-empty string labels.
func CanBeHPKELabel(label any) bool {
	if s, ok := label.(string); ok {
		return s != ""
	}
	n, err := key.ToInt(label)
	if err != nil {
		return false
	}
	switch {
	case n == iana.HeaderParameterReserved:
		return false
	// Registered COSE Header Parameters (RFC 9052 / RFC 9338 / RFC 9528 / RFC 9596 /
	// RFC 9597 / RFC 9921 / RFC 9942 / RFC 9995 / C509 / X.509 / SD-CWT / ETSI).
	case n >= 1 && n <= 7:
		return false
	case n >= 9 && n <= 17:
		return false
	case n >= 22 && n <= 25:
		return false
	case n >= 32 && n <= 35:
		return false
	case n >= 170 && n <= 172:
		return false
	case n >= 256 && n <= 270:
		return false
	case n >= 394 && n <= 396:
		return false
	// Registered COSE Header Algorithm Parameters (ephemeral/static keys, PartyU/V,
	// salt, X.509/C509 sender certs).
	case n >= -3 && n <= -1:
		return false
	case n >= -32 && n <= -20:
		return false
	default:
		return true
	}
}

// HPKEHeaderLabels identifies the negotiated COSE header parameter labels used
// for COSE-HPKE encapsulated key (ek, unprotected) and PSK identifier (psk_id,
// protected). Draft-27 examples use (-4, -5).
type HPKEHeaderLabels struct {
	EK    any
	PSKID any
}

// NewHPKEHeaderLabels validates and constructs an HPKEHeaderLabels pair.
func NewHPKEHeaderLabels(ek, pskID any) (HPKEHeaderLabels, error) {
	labels := HPKEHeaderLabels{EK: ek, PSKID: pskID}
	norm, err := labels.normalized()
	if err != nil {
		return HPKEHeaderLabels{}, err
	}
	return norm, nil
}

// Validate checks that both labels are eligible COSE-HPKE labels and distinct.
func (l HPKEHeaderLabels) Validate() error {
	_, err := l.normalized()
	return err
}

func (l HPKEHeaderLabels) normalized() (HPKEHeaderLabels, error) {
	ek, ok := normalizeLabel(l.EK)
	if !ok || !CanBeHPKELabel(ek) {
		return HPKEHeaderLabels{}, fmt.Errorf("cose/cose: HPKEHeaderLabels: invalid ek header label %v", l.EK)
	}
	pskID, ok := normalizeLabel(l.PSKID)
	if !ok || !CanBeHPKELabel(pskID) {
		return HPKEHeaderLabels{}, fmt.Errorf("cose/cose: HPKEHeaderLabels: invalid psk_id header label %v", l.PSKID)
	}
	if ek == pskID {
		return HPKEHeaderLabels{}, fmt.Errorf("cose/cose: HPKEHeaderLabels: ek and psk_id labels must be distinct (%v)", ek)
	}
	return HPKEHeaderLabels{EK: ek, PSKID: pskID}, nil
}

// HPKESealed holds the outputs of an HPKE single-shot Seal operation.
type HPKESealed struct {
	Enc        []byte
	Ciphertext []byte
}

// Validate ensures both enc and ciphertext are non-empty.
func (s HPKESealed) Validate() error {
	if len(s.Enc) == 0 {
		return errors.New("cose/cose: HPKESealed: enc must not be empty")
	}
	if len(s.Ciphertext) == 0 {
		return errors.New("cose/cose: HPKESealed: ciphertext must not be empty")
	}
	return nil
}

// HPKESealer provides concrete HPKE Seal cryptography for COSE-HPKE Integrated
// Encryption (COSE_Encrypt0) and Key Encryption (COSE_recipient).
type HPKESealer interface {
	// Alg returns the declared COSE-HPKE algorithm identifier and true, or
	// (0, false) when the suite is negotiated out of band.
	Alg() (int, bool)
	// Kid returns the optional recipient key identifier (nil/empty if unused).
	Kid() []byte
	// PSKID returns the non-empty PSK identifier for mode_psk, or nil for mode_base.
	PSKID() []byte
	// HeaderLabels returns the negotiated ek and psk_id COSE header labels.
	HeaderLabels() HPKEHeaderLabels
	// Seal encrypts plaintext under the HPKE ciphersuite with the supplied AAD and info.
	Seal(plaintext, aad, info []byte) (HPKESealed, error)
}

// HPKEOpener provides concrete HPKE Open cryptography for COSE-HPKE Integrated
// Encryption (COSE_Encrypt0) and Key Encryption (COSE_recipient).
type HPKEOpener interface {
	// Alg returns the expected COSE-HPKE algorithm identifier and true, or
	// (0, false) when the suite is negotiated out of band.
	Alg() (int, bool)
	// Kid returns the optional expected key identifier (nil/empty skips matching).
	Kid() []byte
	// PSKID returns the expected non-empty PSK identifier for mode_psk, or nil for mode_base.
	PSKID() []byte
	// HeaderLabels returns the negotiated ek and psk_id COSE header labels.
	HeaderLabels() HPKEHeaderLabels
	// UnderstoodCriticalHeaders returns extra protected "crit" header labels
	// understood by this opener in addition to core COSE headers (and psk_id in mode_psk).
	UnderstoodCriticalHeaders() []any
	// Open decrypts ciphertext using enc, aad, and info.
	Open(enc, ciphertext, aad, info []byte) ([]byte, error)
}

// HPKEContext carries the authenticated AAD, HPKE info, and optional PSK
// identifier prepared for a two-step COSE-HPKE encryption operation.
type HPKEContext struct {
	AAD   []byte
	Info  []byte
	PSKID []byte
}

// HPKEDecryptContext carries the authenticated AAD, HPKE info, encapsulated key
// (ek), and optional PSK identifier extracted for a two-step COSE-HPKE
// decryption operation.
type HPKEDecryptContext struct {
	AAD   []byte
	Info  []byte
	Enc   []byte
	PSKID []byte
}

// HPKERecipientStructure builds the deterministic CBOR-encoded COSE-HPKE
// Recipient_structure passed as HPKE info for Key Encryption
// (draft-ietf-cose-hpke-27 §3.3.1):
//
//	["HPKE Recipient", int/tstr(next_layer_alg), bstr(protected), bstr(extra_info)]
type HPKERecipientStructure struct {
	NextLayerAlg any
	Protected    []byte
	ExtraInfo    []byte
}

// MarshalCBOR encodes the Recipient_structure in RFC 8949 §4.2.1 deterministic
// CBOR while preserving Protected wire bytes verbatim.
func (s HPKERecipientStructure) MarshalCBOR() ([]byte, error) {
	alg, err := normalizeNextLayerAlg(s.NextLayerAlg)
	if err != nil {
		return nil, err
	}
	protected := s.Protected
	if protected == nil {
		protected = []byte{}
	}
	extraInfo := s.ExtraInfo
	if extraInfo == nil {
		extraInfo = []byte{}
	}
	return hpkeCoreDetEncMode.Marshal([]any{
		HPKERecipientContext,
		alg,
		protected,
		extraInfo,
	})
}

func normalizeNextLayerAlg(v any) (any, error) {
	if s, ok := v.(string); ok {
		if s == "" {
			return nil, errors.New("cose/cose: HPKERecipientStructure: next-layer alg string must not be empty")
		}
		return s, nil
	}
	n, err := key.ToInt(v)
	if err != nil {
		return nil, fmt.Errorf("cose/cose: HPKERecipientStructure: invalid next-layer alg, %w", err)
	}
	if n == iana.AlgorithmReserved {
		return nil, errors.New("cose/cose: HPKERecipientStructure: next-layer alg must not be reserved (0)")
	}
	return n, nil
}

type preparedHPKEHeaders struct {
	labels       HPKEHeaderLabels
	unprotDigest []byte
	payloadBytes []byte
}

func newPreparedHPKEHeaders(labels HPKEHeaderLabels, unprotected Headers, payload []byte) (*preparedHPKEHeaders, error) {
	// Snapshot unprotected without labels.EK so Set* can verify nothing else changed.
	snap := make(Headers, len(unprotected))
	for k, v := range unprotected {
		if k == labels.EK {
			continue
		}
		snap[k] = v
	}
	unprotDigest, err := snap.Bytes()
	if err != nil {
		return nil, err
	}
	var payloadCopy []byte
	if payload != nil {
		payloadCopy = append([]byte(nil), payload...)
	}
	return &preparedHPKEHeaders{
		labels:       labels,
		unprotDigest: unprotDigest,
		payloadBytes: payloadCopy,
	}, nil
}

func (p *preparedHPKEHeaders) check(labels HPKEHeaderLabels, unprotected Headers, payload []byte, checkPayload bool) error {
	if p.labels.EK != labels.EK || p.labels.PSKID != labels.PSKID {
		return errors.New("cose/cose: COSE-HPKE header labels changed after prepare")
	}
	snap := make(Headers, len(unprotected))
	for k, v := range unprotected {
		if k == labels.EK {
			continue
		}
		snap[k] = v
	}
	unprotDigest, err := snap.Bytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(p.unprotDigest, unprotDigest) {
		return errors.New("cose/cose: COSE-HPKE unprotected headers changed after prepare")
	}
	if checkPayload && !bytes.Equal(p.payloadBytes, payload) {
		return errors.New("cose/cose: COSE-HPKE payload changed after prepare")
	}
	return nil
}

func validateHPKECommonHeaders(protected, unprotected Headers) error {
	if protected.Has(iana.HeaderParameterIV) || unprotected.Has(iana.HeaderParameterIV) {
		return errors.New("cose/cose: COSE-HPKE must not carry IV header parameter (5)")
	}
	if protected.Has(iana.HeaderParameterPartialIV) || unprotected.Has(iana.HeaderParameterPartialIV) {
		return errors.New("cose/cose: COSE-HPKE must not carry Partial IV header parameter (6)")
	}
	return nil
}

func validateHPKEHeaderPlacement(protected, unprotected Headers, labels HPKEHeaderLabels) error {
	if err := validateHPKECommonHeaders(protected, unprotected); err != nil {
		return err
	}
	if protected.Has(labels.EK) {
		return fmt.Errorf("cose/cose: COSE-HPKE ek header (%v) MUST be unprotected", labels.EK)
	}
	if unprotected.Has(labels.PSKID) {
		return fmt.Errorf("cose/cose: COSE-HPKE psk_id header (%v) MUST be protected", labels.PSKID)
	}
	if unprotected.Has(iana.HeaderParameterAlg) {
		return errors.New("cose/cose: COSE-HPKE alg header (1) MUST be protected when present")
	}
	return nil
}

func requireNonEmptyPSKID(pskID []byte) error {
	if pskID != nil && len(pskID) == 0 {
		return errors.New("cose/cose: COSE-HPKE mode_psk requires non-empty psk_id")
	}
	return nil
}

// prepareHPKEHeaders validates and populates COSE-HPKE headers transactionally.
// On any error, all inserted parameters are rolled back so callers never observe
// partially mutated headers.
func prepareHPKEHeaders(
	protected, unprotected Headers,
	labels HPKEHeaderLabels,
	expectedAlg int,
	hasExpectedAlg bool,
	expectedKid []byte,
	kidInProtected bool,
	expectedPSKID []byte,
) ([]byte, error) {
	normLabels, err := labels.normalized()
	if err != nil {
		return nil, err
	}
	if err := requireNonEmptyPSKID(expectedPSKID); err != nil {
		return nil, err
	}
	if err := validateHPKEHeaderPlacement(protected, unprotected, normLabels); err != nil {
		return nil, err
	}

	var (
		insertedAlg       bool
		insertedKidProt   bool
		insertedKidUnprot bool
		insertedPSKID     bool
	)
	rollback := func() {
		if insertedAlg {
			delete(protected, iana.HeaderParameterAlg)
		}
		if insertedKidProt {
			delete(protected, iana.HeaderParameterKid)
		}
		if insertedKidUnprot {
			delete(unprotected, iana.HeaderParameterKid)
		}
		if insertedPSKID {
			delete(protected, normLabels.PSKID)
		}
	}

	// Validate or insert alg (protected only for HPKE).
	if hasExpectedAlg {
		if expectedAlg == iana.AlgorithmReserved {
			return nil, errors.New("cose/cose: COSE-HPKE alg must not be reserved (0)")
		}
		if protected.Has(iana.HeaderParameterAlg) {
			alg, err := protected.GetInt(iana.HeaderParameterAlg)
			if err != nil {
				return nil, fmt.Errorf("cose/cose: COSE-HPKE invalid protected alg, %w", err)
			}
			if alg != expectedAlg {
				return nil, fmt.Errorf("cose/cose: COSE-HPKE alg mismatch, expected %d, got %d", expectedAlg, alg)
			}
		} else {
			protected[iana.HeaderParameterAlg] = expectedAlg
			insertedAlg = true
		}
	} else {
		if protected.Has(iana.HeaderParameterAlg) {
			return nil, errors.New("cose/cose: out-of-band COSE-HPKE suite must omit alg header (1)")
		}
	}

	// Validate or insert kid.
	if len(expectedKid) > 0 {
		existingKid, hasKid, err := headerBytes(protected, unprotected, iana.HeaderParameterKid)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("cose/cose: COSE-HPKE invalid kid header, %w", err)
		}
		if hasKid {
			if !bytes.Equal(existingKid, expectedKid) {
				rollback()
				return nil, errors.New("cose/cose: COSE-HPKE kid mismatch")
			}
		} else if kidInProtected {
			protected[iana.HeaderParameterKid] = append([]byte(nil), expectedKid...)
			insertedKidProt = true
		} else {
			unprotected[iana.HeaderParameterKid] = append([]byte(nil), expectedKid...)
			insertedKidUnprot = true
		}
	}

	// Validate or insert psk_id (protected only in mode_psk; forbidden in mode_base).
	if expectedPSKID != nil {
		if protected.Has(normLabels.PSKID) {
			existingPSK, err := protected.GetBytes(normLabels.PSKID)
			if err != nil {
				rollback()
				return nil, fmt.Errorf("cose/cose: COSE-HPKE invalid psk_id header, %w", err)
			}
			if !bytes.Equal(existingPSK, expectedPSKID) {
				rollback()
				return nil, errors.New("cose/cose: COSE-HPKE psk_id mismatch")
			}
		} else {
			protected[normLabels.PSKID] = append([]byte(nil), expectedPSKID...)
			insertedPSKID = true
		}
	} else if protected.Has(normLabels.PSKID) {
		rollback()
		return nil, errors.New("cose/cose: COSE-HPKE mode_base must not carry a psk_id header parameter")
	}

	if err := checkHeaders(protected, unprotected); err != nil {
		rollback()
		return nil, err
	}
	protectedRaw, err := protected.Bytes()
	if err != nil {
		rollback()
		return nil, err
	}
	return protectedRaw, nil
}

func extractHPKEDecryptionHeaders(
	protected, unprotected Headers,
	labels HPKEHeaderLabels,
	expectedAlg int,
	hasExpectedAlg bool,
	expectedPSKID []byte,
	understoodCrit []any,
) (enc []byte, pskID []byte, err error) {
	normLabels, err := labels.normalized()
	if err != nil {
		return nil, nil, err
	}
	if err := requireNonEmptyPSKID(expectedPSKID); err != nil {
		return nil, nil, err
	}
	if err := checkHeaders(protected, unprotected); err != nil {
		return nil, nil, err
	}
	if err := validateHPKEHeaderPlacement(protected, unprotected, normLabels); err != nil {
		return nil, nil, err
	}

	if hasExpectedAlg {
		if expectedAlg == iana.AlgorithmReserved {
			return nil, nil, errors.New("cose/cose: COSE-HPKE alg must not be reserved (0)")
		}
		if !protected.Has(iana.HeaderParameterAlg) {
			return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE missing protected alg (%d)", expectedAlg)
		}
		alg, err := protected.GetInt(iana.HeaderParameterAlg)
		if err != nil {
			return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE invalid protected alg, %w", err)
		}
		if alg != expectedAlg {
			return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE alg mismatch, expected %d, got %d", expectedAlg, alg)
		}
	} else if protected.Has(iana.HeaderParameterAlg) {
		return nil, nil, errors.New("cose/cose: out-of-band COSE-HPKE suite must omit alg header (1)")
	}

	if !unprotected.Has(normLabels.EK) {
		return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE missing unprotected ek header (%v)", normLabels.EK)
	}
	enc, err = unprotected.GetBytes(normLabels.EK)
	if err != nil {
		return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE invalid ek header (%v), %w", normLabels.EK, err)
	}
	if len(enc) == 0 {
		return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE ek header (%v) must not be empty", normLabels.EK)
	}

	understood := make([]any, 0, len(understoodCrit)+1)
	understood = append(understood, understoodCrit...)

	if expectedPSKID != nil {
		if !protected.Has(normLabels.PSKID) {
			return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE mode_psk missing protected psk_id (%v)", normLabels.PSKID)
		}
		hdrPSK, err := protected.GetBytes(normLabels.PSKID)
		if err != nil {
			return nil, nil, fmt.Errorf("cose/cose: COSE-HPKE invalid psk_id header (%v), %w", normLabels.PSKID, err)
		}
		if len(hdrPSK) == 0 {
			return nil, nil, errors.New("cose/cose: COSE-HPKE psk_id header must not be empty")
		}
		if !bytes.Equal(hdrPSK, expectedPSKID) {
			return nil, nil, errors.New("cose/cose: COSE-HPKE psk_id mismatch")
		}
		pskID = append([]byte(nil), hdrPSK...)
		understood = append(understood, normLabels.PSKID)
	} else if protected.Has(normLabels.PSKID) {
		return nil, nil, errors.New("cose/cose: COSE-HPKE mode_base must not carry a psk_id header parameter")
	}

	if err := CheckCriticalHeaders(protected, understood...); err != nil {
		return nil, nil, err
	}

	return append([]byte(nil), enc...), pskID, nil
}

func checkHPKEKid(protected, unprotected Headers, expectedKid []byte) error {
	if len(expectedKid) == 0 {
		return nil
	}
	msgKid, hasKid, err := headerBytes(protected, unprotected, iana.HeaderParameterKid)
	if err != nil {
		return fmt.Errorf("cose/cose: COSE-HPKE invalid kid header, %w", err)
	}
	if hasKid && !bytes.Equal(msgKid, expectedKid) {
		return errors.New("cose/cose: COSE-HPKE kid mismatch")
	}
	return nil
}

// validateProtectedState verifies that mutable map headers still semantically
// match the authenticated protectedRaw bytes captured on decode/prepare without
// replacing non-canonical wire bytes.
func validateProtectedState(protected Headers, protectedRaw []byte) error {
	if len(protected) == 0 {
		if len(protectedRaw) == 0 {
			return nil
		}
		decoded, raw, err := protectedHeadersFromBytes(protectedRaw)
		if err != nil || len(decoded) != 0 || len(raw) != 0 {
			return errors.New("cose/cose: protected headers modified after decode/prepare")
		}
		return nil
	}
	encoded, err := protected.Bytes()
	if err != nil {
		return err
	}
	if bytes.Equal(encoded, protectedRaw) {
		return nil
	}
	// Semantic fallback for decoded non-canonical protected headers.
	decoded, err := HeadersFromBytes(protectedRaw)
	if err != nil {
		return errors.New("cose/cose: protected headers modified after decode/prepare")
	}
	canonicalDecoded, err := decoded.Bytes()
	if err != nil {
		return errors.New("cose/cose: protected headers modified after decode/prepare")
	}
	if !bytes.Equal(encoded, canonicalDecoded) {
		return errors.New("cose/cose: protected headers modified after decode/prepare")
	}
	return nil
}
