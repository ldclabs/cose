// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package cwt implements CBOR Web Token (CWT) as defined in RFC8392.
// https://datatracker.ietf.org/doc/html/rfc8392.
package cwt

import (
	"fmt"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

// Claims represents a set of common claims for CWT.
type Claims struct {
	Issuer     string      `cbor:"1,keyasint,omitempty" json:"iss,omitempty"`
	Subject    string      `cbor:"2,keyasint,omitempty" json:"sub,omitempty"`
	Audience   string      `cbor:"3,keyasint,omitempty" json:"aud,omitempty"`
	Expiration uint64      `cbor:"4,keyasint,omitempty" json:"exp,omitempty"` // seconds since epoch
	NotBefore  uint64      `cbor:"5,keyasint,omitempty" json:"nbf,omitempty"` // seconds since epoch
	IssuedAt   uint64      `cbor:"6,keyasint,omitempty" json:"iat,omitempty"` // seconds since epoch
	CWTID      key.ByteStr `cbor:"7,keyasint,omitempty" json:"cti,omitempty"`

	expirationSet bool `cbor:"-" json:"-"`
}

// UnmarshalCBOR implements CBOR unmarshaling while preserving whether exp was
// explicitly present. A zero numeric date is invalid when present, but a missing
// exp may be allowed by ValidatorOpts.AllowMissingExpiration.
func (c *Claims) UnmarshalCBOR(data []byte) error {
	var cm ClaimsMap
	if err := cm.UnmarshalCBOR(data); err != nil {
		return err
	}

	claims := Claims{}
	var err error
	if claims.Issuer, err = cm.GetString(iana.CWTClaimIss); err != nil {
		return err
	}
	if claims.Subject, err = cm.GetString(iana.CWTClaimSub); err != nil {
		return err
	}
	if claims.Audience, err = cm.GetString(iana.CWTClaimAud); err != nil {
		return err
	}
	if cm.Has(iana.CWTClaimExp) {
		claims.expirationSet = true
		if claims.Expiration, err = cm.GetUint64(iana.CWTClaimExp); err != nil {
			return err
		}
	}
	if claims.NotBefore, err = cm.GetUint64(iana.CWTClaimNbf); err != nil {
		return err
	}
	if claims.IssuedAt, err = cm.GetUint64(iana.CWTClaimIat); err != nil {
		return err
	}
	if claims.CWTID, err = cm.GetBytes(iana.CWTClaimCti); err != nil {
		return err
	}

	*c = claims
	return nil
}

// GoString keeps %#v output focused on public claims, not internal presence bits.
func (c Claims) GoString() string {
	return fmt.Sprintf("cwt.Claims{Issuer:%#v, Subject:%#v, Audience:%#v, Expiration:%#x, NotBefore:%#x, IssuedAt:%#x, CWTID:%#v}",
		c.Issuer, c.Subject, c.Audience, c.Expiration, c.NotBefore, c.IssuedAt, c.CWTID)
}

// Bytesify returns a CBOR-encoded byte slice.
// It returns nil if MarshalCBOR failed.
func (c *Claims) Bytesify() []byte {
	b, _ := key.MarshalCBOR(c)
	return b
}
