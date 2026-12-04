// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package key

import (
	"crypto"
	_ "crypto/sha256" // RFC 9679 requires SHA-256 even when only key is imported.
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
		crv, err := k.requiredThumbprintInt(iana.OKPKeyParameterCrv, "crv")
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
		crv, err := k.requiredThumbprintInt(iana.EC2KeyParameterCrv, "crv")
		if err != nil {
			return nil, err
		}
		x, err := k.thumbprintCoordinate(iana.EC2KeyParameterX, "x", crv)
		if err != nil {
			return nil, err
		}
		if !k.Has(iana.EC2KeyParameterY) {
			return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required y parameter")
		}
		if _, err := k.GetBool(iana.EC2KeyParameterY); err == nil {
			return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: compressed EC2 keys (boolean y) are not allowed per RFC 9679 §4.2")
		}
		y, err := k.thumbprintCoordinate(iana.EC2KeyParameterY, "y", crv)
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
		alg, err := k.requiredThumbprintInt(iana.KeyParameterAlg, "alg")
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

func (k Key) requiredThumbprintInt(param int, name string) (int, error) {
	if !k.Has(param) {
		return 0, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required %s parameter", name)
	}
	return k.GetInt(param)
}

func (k Key) requiredThumbprintBytes(param int, name string) ([]byte, error) {
	if !k.Has(param) {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: missing required %s parameter", name)
	}
	b, err := k.GetBytes(param)
	if err != nil {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: invalid %s parameter, %w", name, err)
	}
	if b == nil {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: null %s parameter", name)
	}
	return b, nil
}

// RFC 9053 §7.1.1 uses fixed-width coordinates. Older key constructors
// can omit leading zero octets when converting a coordinate from big.Int.
func (k Key) thumbprintCoordinate(param int, name string, crv int) ([]byte, error) {
	b, err := k.requiredThumbprintBytes(param, name)
	if err != nil {
		return nil, err
	}
	var size int
	switch crv {
	case iana.EllipticCurveP_256, iana.EllipticCurveSecp256k1:
		size = 32
	case iana.EllipticCurveP_384:
		size = 48
	case iana.EllipticCurveP_521:
		size = 66
	default:
		return b, nil
	}
	if len(b) == size {
		return b, nil
	}
	if len(b) > size {
		return nil, fmt.Errorf("cose/key: Key.ThumbprintInput: %s exceeds %d bytes", name, size)
	}
	padded := make([]byte, size)
	copy(padded[size-len(b):], b)
	return padded, nil
}
