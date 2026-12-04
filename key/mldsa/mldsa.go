// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package mldsa implements pure ML-DSA (FIPS 204) digital signatures for COSE
// as defined in RFC 9964 using Algorithm Key Pair (AKP) keys.
//
// Signing defaults to FIPS 204 hedged signing; explicit deterministic signing
// is available via NewDeterministicSigner, NewSignerWithMode, and
// Signer.SignDeterministic.
package mldsa

import (
	"bytes"
	"fmt"

	gomldsa "filippo.io/mldsa"

	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

// SeedSize is the FIPS 204 / RFC 9964 §4 ML-DSA private key seed size in bytes.
const SeedSize = gomldsa.PrivateKeySize

// SigningMode selects between FIPS 204 hedged signing (default) and
// deterministic signing.
type SigningMode int

const (
	// SigningModeHedged mixes fresh randomness during signing (FIPS 204 default).
	SigningModeHedged SigningMode = iota
	// SigningModeDeterministic produces deterministic FIPS 204 signatures
	// without per-signature randomness (useful for test vectors and
	// deterministic protocols).
	SigningModeDeterministic
)

// GenerateKey generates a new AKP COSE_Key for the specified ML-DSA algorithm
// (iana.AlgorithmML_DSA_44, iana.AlgorithmML_DSA_65, or iana.AlgorithmML_DSA_87).
// When alg is 0 (iana.AlgorithmReserved), iana.AlgorithmML_DSA_65 is used.
func GenerateKey(alg int) (key.Key, error) {
	if alg == iana.AlgorithmReserved {
		alg = iana.AlgorithmML_DSA_65
	}
	params, ok := getParams(alg)
	if !ok {
		return nil, fmt.Errorf("cose/key/mldsa: GenerateKey: unsupported algorithm %d", alg)
	}
	priv, err := gomldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: GenerateKey: %w", err)
	}
	return KeyFromPrivate(priv)
}

// KeyFromSeed creates a private AKP COSE_Key from a 32-byte FIPS 204 seed.
func KeyFromSeed(alg int, seed []byte) (key.Key, error) {
	params, ok := getParams(alg)
	if !ok {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromSeed: unsupported algorithm %d", alg)
	}
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromSeed: invalid seed size, expected %d, got %d",
			SeedSize, len(seed))
	}
	priv, err := gomldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromSeed: %w", err)
	}
	return KeyFromPrivate(priv)
}

// KeyFromPrivate returns an AKP COSE_Key for the given ML-DSA private key.
func KeyFromPrivate(pk *gomldsa.PrivateKey) (key.Key, error) {
	if pk == nil {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromPrivate: nil private key")
	}
	alg, ok := getAlg(pk.PublicKey().Parameters())
	if !ok {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromPrivate: unsupported parameters %v", pk.PublicKey().Parameters())
	}
	pubBytes := pk.PublicKey().Bytes()
	seedBytes := pk.Bytes()
	return key.Key{
		iana.KeyParameterKty:     iana.KeyTypeAKP,
		iana.KeyParameterKid:     key.SumKid(pubBytes),
		iana.KeyParameterAlg:     alg,
		iana.AKPKeyParameterPub:  pubBytes,
		iana.AKPKeyParameterPriv: seedBytes,
	}, nil
}

// KeyToPrivate converts an AKP COSE_Key to a *mldsa.PrivateKey after verifying
// that the stored public key matches the key derived from the 32-byte seed
// (RFC 9964 §7.4).
func KeyToPrivate(k key.Key) (*gomldsa.PrivateKey, error) {
	if err := CheckKey(k); err != nil {
		return nil, err
	}
	if !k.Has(iana.AKPKeyParameterPriv) {
		return nil, fmt.Errorf("cose/key/mldsa: KeyToPrivate: missing private key parameter")
	}

	params, _ := getParams(int(k.Alg()))
	seed, _ := k.GetBytes(iana.AKPKeyParameterPriv)
	priv, err := gomldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: KeyToPrivate: %w", err)
	}

	pub, _ := k.GetBytes(iana.AKPKeyParameterPub)
	if !bytes.Equal(priv.PublicKey().Bytes(), pub) {
		return nil, fmt.Errorf("cose/key/mldsa: KeyToPrivate: parameter pub does not match derived public key")
	}
	return priv, nil
}

// KeyFromPublic returns a public AKP COSE_Key for the given ML-DSA public key.
func KeyFromPublic(pk *gomldsa.PublicKey) (key.Key, error) {
	if pk == nil {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromPublic: nil public key")
	}
	alg, ok := getAlg(pk.Parameters())
	if !ok {
		return nil, fmt.Errorf("cose/key/mldsa: KeyFromPublic: unsupported parameters %v", pk.Parameters())
	}
	pubBytes := pk.Bytes()
	return key.Key{
		iana.KeyParameterKty:    iana.KeyTypeAKP,
		iana.KeyParameterKid:    key.SumKid(pubBytes),
		iana.KeyParameterAlg:    alg,
		iana.AKPKeyParameterPub: pubBytes,
	}, nil
}

// KeyToPublic converts an AKP COSE_Key (public or private) to a *mldsa.PublicKey.
func KeyToPublic(k key.Key) (*gomldsa.PublicKey, error) {
	pk, err := ToPublicKey(k)
	if err != nil {
		return nil, err
	}
	params, _ := getParams(int(pk.Alg()))
	pubBytes, _ := pk.GetBytes(iana.AKPKeyParameterPub)
	pub, err := gomldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: KeyToPublic: %w", err)
	}
	return pub, nil
}

// CheckKey checks whether k is a valid RFC 9964 ML-DSA AKP COSE_Key.
func CheckKey(k key.Key) error {
	if k == nil {
		return fmt.Errorf("cose/key/mldsa: CheckKey: nil key")
	}
	if k.Kty() != iana.KeyTypeAKP {
		return fmt.Errorf(`cose/key/mldsa: CheckKey: invalid key type, expected "AKP":7, got %d`, k.Kty())
	}
	if !k.Has(iana.KeyParameterAlg) {
		return fmt.Errorf("cose/key/mldsa: CheckKey: missing required alg parameter")
	}

	for p := range k {
		switch p {
		case iana.KeyParameterKty, iana.KeyParameterKid, iana.KeyParameterAlg,
			iana.AKPKeyParameterPub, iana.AKPKeyParameterPriv:
			// allowed
		case iana.KeyParameterKeyOps:
			ops, err := k.OpsChecked()
			if err != nil {
				return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter key_ops, %w", err)
			}
			for _, op := range ops {
				switch op {
				case iana.KeyOperationSign, iana.KeyOperationVerify:
					// allowed
				default:
					return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter key_ops %d", op)
				}
			}
			if !k.Has(iana.AKPKeyParameterPriv) && !ops.Has(iana.KeyOperationVerify) {
				return fmt.Errorf(`cose/key/mldsa: CheckKey: invalid parameter key_ops, missing "verify":2`)
			}
		default:
			return fmt.Errorf("cose/key/mldsa: CheckKey: redundant parameter %v", p)
		}
	}

	alg, err := k.GetInt(iana.KeyParameterAlg)
	if err != nil {
		return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter alg, %w", err)
	}
	params, ok := getParams(alg)
	if !ok {
		return fmt.Errorf("cose/key/mldsa: CheckKey: algorithm mismatch %d", alg)
	}

	if !k.Has(iana.AKPKeyParameterPub) {
		return fmt.Errorf("cose/key/mldsa: CheckKey: missing required pub parameter")
	}
	pub, err := k.GetBytes(iana.AKPKeyParameterPub)
	if err != nil || len(pub) != params.PublicKeySize() {
		return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter pub, expected %d bytes", params.PublicKeySize())
	}

	hasPriv := k.Has(iana.AKPKeyParameterPriv)
	if hasPriv {
		priv, err := k.GetBytes(iana.AKPKeyParameterPriv)
		if err != nil || len(priv) != SeedSize {
			return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter priv, expected %d bytes", SeedSize)
		}
	}

	if k.Has(iana.KeyParameterKid) {
		if kid, err := k.GetBytes(iana.KeyParameterKid); err != nil || len(kid) == 0 {
			return fmt.Errorf("cose/key/mldsa: CheckKey: invalid parameter kid")
		}
	}

	return nil
}

// ToPublicKey converts a private ML-DSA AKP COSE_Key to a public key.
// If k is already a public key, it is returned as-is after validation.
// When private key material is present, the stored pub parameter is verified
// against the key derived from priv before stripping priv (RFC 9964 §7.4).
func ToPublicKey(k key.Key) (key.Key, error) {
	if err := CheckKey(k); err != nil {
		return nil, err
	}
	if !k.Has(iana.AKPKeyParameterPriv) {
		return k, nil
	}

	priv, err := KeyToPrivate(k)
	if err != nil {
		return nil, err
	}

	pk := key.Key{
		iana.KeyParameterKty:    iana.KeyTypeAKP,
		iana.KeyParameterAlg:    k[iana.KeyParameterAlg],
		iana.AKPKeyParameterPub: priv.PublicKey().Bytes(),
	}
	if v, ok := k[iana.KeyParameterKid]; ok {
		pk[iana.KeyParameterKid] = v
	}
	if _, ok := k[iana.KeyParameterKeyOps]; ok {
		pk[iana.KeyParameterKeyOps] = key.Ops{iana.KeyOperationVerify}
	}
	return pk, nil
}

// Signer signs COSE messages with ML-DSA using either hedged (default) or
// deterministic mode.
type Signer struct {
	key     key.Key
	privKey *gomldsa.PrivateKey
	mode    SigningMode
}

// NewSigner creates a key.Signer for the given private ML-DSA AKP COSE_Key
// using FIPS 204 hedged signing by default.
func NewSigner(k key.Key) (key.Signer, error) {
	signer, err := NewSignerWithMode(k, SigningModeHedged)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// NewDeterministicSigner creates a key.Signer for the given private ML-DSA AKP
// COSE_Key using FIPS 204 deterministic signing.
func NewDeterministicSigner(k key.Key) (key.Signer, error) {
	signer, err := NewSignerWithMode(k, SigningModeDeterministic)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// NewSignerWithMode creates an ML-DSA *Signer configured with the requested
// FIPS 204 signing mode.
func NewSignerWithMode(k key.Key, mode SigningMode) (*Signer, error) {
	if mode != SigningModeHedged && mode != SigningModeDeterministic {
		return nil, fmt.Errorf("cose/key/mldsa: NewSignerWithMode: invalid signing mode %d", mode)
	}
	if err := k.CheckOp(iana.KeyOperationSign); err != nil {
		return nil, fmt.Errorf(`cose/key/mldsa: NewSigner: invalid key_ops, missing "sign":1: %w`, err)
	}
	privKey, err := KeyToPrivate(k)
	if err != nil {
		return nil, err
	}
	return &Signer{key: k, privKey: privKey, mode: mode}, nil
}

// SigningMode returns the signing mode used by Sign.
func (s *Signer) SigningMode() SigningMode {
	return s.mode
}

// Sign implements the key.Signer interface using pure ML-DSA (empty context)
// and the Signer's configured SigningMode.
func (s *Signer) Sign(data []byte) ([]byte, error) {
	if s.mode == SigningModeDeterministic {
		return s.SignDeterministic(data)
	}
	return s.SignHedged(data)
}

// SignHedged computes a pure ML-DSA hedged signature (FIPS 204 default).
func (s *Signer) SignHedged(data []byte) ([]byte, error) {
	if err := s.key.CheckOp(iana.KeyOperationSign); err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: Signer.Sign: invalid key_ops")
	}
	sig, err := s.privKey.Sign(nil, data, nil)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: Signer.Sign: %w", err)
	}
	return sig, nil
}

// SignDeterministic computes a pure ML-DSA deterministic signature (FIPS 204).
func (s *Signer) SignDeterministic(data []byte) ([]byte, error) {
	if err := s.key.CheckOp(iana.KeyOperationSign); err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: Signer.SignDeterministic: invalid key_ops")
	}
	sig, err := s.privKey.SignDeterministic(data, nil)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: Signer.SignDeterministic: %w", err)
	}
	return sig, nil
}

// Key implements the key.Signer interface.
func (s *Signer) Key() key.Key {
	return s.key
}

// Verifier verifies pure ML-DSA COSE signatures.
type Verifier struct {
	key    key.Key
	pubKey *gomldsa.PublicKey
}

// NewVerifier creates a key.Verifier for the given ML-DSA AKP COSE_Key.
func NewVerifier(k key.Key) (key.Verifier, error) {
	if err := k.CheckOp(iana.KeyOperationVerify); err != nil {
		return nil, fmt.Errorf(`cose/key/mldsa: NewVerifier: invalid key_ops, missing "verify":2: %w`, err)
	}
	pk, err := ToPublicKey(k)
	if err != nil {
		return nil, err
	}
	params, _ := getParams(int(pk.Alg()))
	pubBytes, _ := pk.GetBytes(iana.AKPKeyParameterPub)
	pubKey, err := gomldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("cose/key/mldsa: NewVerifier: %w", err)
	}
	return &Verifier{key: pk, pubKey: pubKey}, nil
}

// Verify implements the key.Verifier interface using pure ML-DSA (empty context).
func (v *Verifier) Verify(data, sig []byte) error {
	if err := v.key.CheckOp(iana.KeyOperationVerify); err != nil {
		return fmt.Errorf("cose/key/mldsa: Verifier.Verify: invalid key_ops")
	}
	if err := gomldsa.Verify(v.pubKey, data, sig, nil); err != nil {
		return fmt.Errorf("cose/key/mldsa: Verifier.Verify: invalid signature")
	}
	return nil
}

// Key implements the key.Verifier interface.
func (v *Verifier) Key() key.Key {
	return v.key
}

func getParams(alg int) (gomldsa.Parameters, bool) {
	switch alg {
	case iana.AlgorithmML_DSA_44:
		return gomldsa.MLDSA44(), true
	case iana.AlgorithmML_DSA_65:
		return gomldsa.MLDSA65(), true
	case iana.AlgorithmML_DSA_87:
		return gomldsa.MLDSA87(), true
	default:
		return gomldsa.Parameters{}, false
	}
}

func getAlg(params gomldsa.Parameters) (int, bool) {
	switch params {
	case gomldsa.MLDSA44():
		return iana.AlgorithmML_DSA_44, true
	case gomldsa.MLDSA65():
		return iana.AlgorithmML_DSA_65, true
	case gomldsa.MLDSA87():
		return iana.AlgorithmML_DSA_87, true
	default:
		return 0, false
	}
}
