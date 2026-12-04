// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package key

import (
	"fmt"

	"github.com/ldclabs/cose/iana"
)

// MLDSASeedSize is the FIPS 204 / RFC 9964 §4 private key seed size in bytes.
const MLDSASeedSize = 32

// MLDSAPublicKeySize returns the FIPS 204 public key length in bytes for an
// ML-DSA COSE algorithm identifier.
func MLDSAPublicKeySize(alg int) (int, bool) {
	switch alg {
	case iana.AlgorithmML_DSA_44:
		return 1312, true
	case iana.AlgorithmML_DSA_65:
		return 1952, true
	case iana.AlgorithmML_DSA_87:
		return 2592, true
	default:
		return 0, false
	}
}

// NewAKPPublicKey constructs a validated Algorithm Key Pair (AKP) public COSE_Key
// (RFC 9964 §4).
func NewAKPPublicKey(alg int, pub []byte) (Key, error) {
	if alg == iana.AlgorithmReserved {
		return nil, fmt.Errorf("cose/key: NewAKPPublicKey: alg must not be reserved (0)")
	}
	pubCopy := append([]byte(nil), pub...)
	k := Key{
		iana.KeyParameterKty:    iana.KeyTypeAKP,
		iana.KeyParameterAlg:    alg,
		iana.AKPKeyParameterPub: pubCopy,
	}
	if err := k.CheckAKP(); err != nil {
		return nil, err
	}
	return k, nil
}

// NewAKPPrivateKey constructs a validated Algorithm Key Pair (AKP) private COSE_Key
// containing both public and private key parameters (RFC 9964 §4).
func NewAKPPrivateKey(alg int, pub, priv []byte) (Key, error) {
	if alg == iana.AlgorithmReserved {
		return nil, fmt.Errorf("cose/key: NewAKPPrivateKey: alg must not be reserved (0)")
	}
	pubCopy := append([]byte(nil), pub...)
	privCopy := append([]byte(nil), priv...)
	k := Key{
		iana.KeyParameterKty:     iana.KeyTypeAKP,
		iana.KeyParameterAlg:     alg,
		iana.AKPKeyParameterPub:  pubCopy,
		iana.AKPKeyParameterPriv: privCopy,
	}
	if err := k.CheckAKP(); err != nil {
		return nil, err
	}
	return k, nil
}

// AKPPub returns the AKP public key bytes (label -1) after checking kty == KeyTypeAKP.
// Returns (nil, nil) if parameter -1 is absent.
func (k Key) AKPPub() ([]byte, error) {
	if k.Kty() != iana.KeyTypeAKP {
		return nil, fmt.Errorf(`cose/key: Key.AKPPub: invalid key type, expected "AKP":7, got %d`, k.Kty())
	}
	return k.GetBytes(iana.AKPKeyParameterPub)
}

// AKPPriv returns the AKP private key bytes (label -2) after checking kty == KeyTypeAKP.
// Returns (nil, nil) if parameter -2 is absent.
func (k Key) AKPPriv() ([]byte, error) {
	if k.Kty() != iana.KeyTypeAKP {
		return nil, fmt.Errorf(`cose/key: Key.AKPPriv: invalid key type, expected "AKP":7, got %d`, k.Kty())
	}
	return k.GetBytes(iana.AKPKeyParameterPriv)
}

// CheckAKP validates the structural wire requirements for an Algorithm Key Pair
// (AKP) COSE_Key as specified in RFC 9964 §4 without requiring a cryptographic
// provider package.
func (k Key) CheckAKP() error {
	if k == nil {
		return fmt.Errorf("cose/key: Key.CheckAKP: nil key")
	}
	if k.Kty() != iana.KeyTypeAKP {
		return fmt.Errorf(`cose/key: Key.CheckAKP: invalid key type, expected "AKP":7, got %d`, k.Kty())
	}
	if !k.Has(iana.KeyParameterAlg) {
		return fmt.Errorf("cose/key: Key.CheckAKP: missing required alg parameter")
	}

	var intAlg int
	var hasIntAlg bool
	if a, err := k.GetInt(iana.KeyParameterAlg); err == nil {
		if a == iana.AlgorithmReserved {
			return fmt.Errorf("cose/key: Key.CheckAKP: alg must not be reserved (0)")
		}
		intAlg = a
		hasIntAlg = true
	} else if s, serr := k.GetString(iana.KeyParameterAlg); serr != nil || s == "" {
		return fmt.Errorf("cose/key: Key.CheckAKP: invalid alg parameter")
	}

	if k.Has(iana.KeyParameterKeyOps) {
		if _, err := k.OpsChecked(); err != nil {
			return fmt.Errorf("cose/key: Key.CheckAKP: %w", err)
		}
	}
	if k.Has(iana.KeyParameterKid) {
		if _, err := k.GetBytes(iana.KeyParameterKid); err != nil {
			return fmt.Errorf("cose/key: Key.CheckAKP: invalid kid parameter, %w", err)
		}
	}
	if k.Has(iana.KeyParameterBaseIV) {
		if _, err := k.GetBytes(iana.KeyParameterBaseIV); err != nil {
			return fmt.Errorf("cose/key: Key.CheckAKP: invalid base_iv parameter, %w", err)
		}
	}

	if !k.Has(iana.AKPKeyParameterPub) {
		return fmt.Errorf("cose/key: Key.CheckAKP: missing required pub parameter")
	}
	pub, err := k.GetBytes(iana.AKPKeyParameterPub)
	if err != nil {
		return fmt.Errorf("cose/key: Key.CheckAKP: invalid pub parameter, %w", err)
	}
	if len(pub) == 0 {
		return fmt.Errorf("cose/key: Key.CheckAKP: pub parameter must not be empty")
	}

	hasPriv := k.Has(iana.AKPKeyParameterPriv)
	var priv []byte
	if hasPriv {
		priv, err = k.GetBytes(iana.AKPKeyParameterPriv)
		if err != nil {
			return fmt.Errorf("cose/key: Key.CheckAKP: invalid priv parameter, %w", err)
		}
		if len(priv) == 0 {
			return fmt.Errorf("cose/key: Key.CheckAKP: priv parameter must not be empty")
		}
	}

	if hasIntAlg {
		if expectedPub, ok := MLDSAPublicKeySize(intAlg); ok {
			if len(pub) != expectedPub {
				return fmt.Errorf("cose/key: Key.CheckAKP: ML-DSA public key must be %d bytes, got %d", expectedPub, len(pub))
			}
			if hasPriv && len(priv) != MLDSASeedSize {
				return fmt.Errorf("cose/key: Key.CheckAKP: ML-DSA private seed must be %d bytes, got %d", MLDSASeedSize, len(priv))
			}
		}
	}

	return nil
}
