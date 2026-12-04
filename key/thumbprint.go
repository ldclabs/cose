// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package key

import (
	"crypto"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"github.com/ldclabs/cose/iana"
)

var coreDetEncMode, _ = cbor.CoreDetEncOptions().EncMode()

// ThumbprintInput returns the RFC 8949 §4.2.1 deterministic CBOR encoding of
// the required key parameters used as the hash input for COSE Key Thumbprints
// (RFC 9679 and RFC 9964 §6).
//
// Supported key types: OKP (1), uncompressed EC2 (2), RSA (3), Symmetric (4),
// HSS-LMS (5), and AKP (7). Compressed EC2 keys (boolean y) are rejected per
// RFC 9679 §4.2.
func (k Key) ThumbprintInput() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: nil key")
	}

	kty := k.Kty()
	fields := make(map[int]any, 4)

	switch kty {
	case iana.KeyTypeOKP:
		crv, err := k.requiredThumbprintLabel(iana.OKPKeyParameterCrv, "crv")
		if err != nil {
			return nil, err
		}
		x, err := k.requiredThumbprintBytes(iana.OKPKeyParameterX, "x")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeOKP
		fields[iana.OKPKeyParameterCrv] = crv
		fields[iana.OKPKeyParameterX] = x

	case iana.KeyTypeEC2:
		crv, err := k.requiredThumbprintLabel(iana.EC2KeyParameterCrv, "crv")
		if err != nil {
			return nil, err
		}
		x, err := k.requiredThumbprintBytes(iana.EC2KeyParameterX, "x")
		if err != nil {
			return nil, err
		}
		if !k.Has(iana.EC2KeyParameterY) {
			return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required y parameter")
		}
		if _, err := k.GetBool(iana.EC2KeyParameterY); err == nil {
			return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: compressed EC2 keys (boolean y) are not allowed per RFC 9679 §4.2")
		}
		y, err := k.requiredThumbprintBytes(iana.EC2KeyParameterY, "y")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeEC2
		fields[iana.EC2KeyParameterCrv] = crv
		fields[iana.EC2KeyParameterX] = x
		fields[iana.EC2KeyParameterY] = y

	case iana.KeyTypeRSA:
		n, err := k.requiredThumbprintBytes(iana.RSAKeyParameterN, "n")
		if err != nil {
			return nil, err
		}
		e, err := k.requiredThumbprintBytes(iana.RSAKeyParameterE, "e")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeRSA
		fields[iana.RSAKeyParameterN] = n
		fields[iana.RSAKeyParameterE] = e

	case iana.KeyTypeSymmetric:
		symK, err := k.requiredThumbprintBytes(iana.SymmetricKeyParameterK, "k")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeSymmetric
		fields[iana.SymmetricKeyParameterK] = symK

	case iana.KeyTypeHSS_LMS:
		pub, err := k.requiredThumbprintBytes(iana.HSS_LMSKeyParameterPub, "pub")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeHSS_LMS
		fields[iana.HSS_LMSKeyParameterPub] = pub

	case iana.KeyTypeAKP:
		if err := k.CheckAKP(); err != nil {
			return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: %w", err)
		}
		alg, err := k.requiredThumbprintLabel(iana.KeyParameterAlg, "alg")
		if err != nil {
			return nil, err
		}
		pub, err := k.requiredThumbprintBytes(iana.AKPKeyParameterPub, "pub")
		if err != nil {
			return nil, err
		}
		fields[iana.KeyParameterKty] = iana.KeyTypeAKP
		fields[iana.KeyParameterAlg] = alg
		fields[iana.AKPKeyParameterPub] = pub

	default:
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: unsupported key type %d", kty)
	}

	return coreDetEncMode.Marshal(fields)
}

// Thumbprint computes the COSE Key Thumbprint (RFC 9679 / RFC 9964 §6) using
// hash function h. When h is 0, crypto.SHA256 is used.
func (k Key) Thumbprint(h crypto.Hash) ([]byte, error) {
	if h == 0 {
		h = crypto.SHA256
	}
	input, err := k.ThumbprintInput()
	if err != nil {
		return nil, err
	}
	return ComputeHash(h, input)
}

func (k Key) requiredThumbprintLabel(param int, name string) (any, error) {
	if !k.Has(param) {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required %s parameter", name)
	}
	if v, err := k.GetInt(param); err == nil {
		return v, nil
	}
	if s, err := k.GetString(param); err == nil {
		return s, nil
	}
	return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: invalid %s parameter type", name)
}

func (k Key) requiredThumbprintBytes(param int, name string) ([]byte, error) {
	if !k.Has(param) {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required %s parameter", name)
	}
	b, err := k.GetBytes(param)
	if err != nil {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: invalid %s parameter, %w", name, err)
	}
	return b, nil
}
