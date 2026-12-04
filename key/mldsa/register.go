// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mldsa

import (
	"github.com/ldclabs/cose/iana"
	"github.com/ldclabs/cose/key"
)

func init() {
	key.RegisterSigner(iana.KeyTypeAKP, iana.AlgorithmML_DSA_44, 0, NewSigner)
	key.RegisterSigner(iana.KeyTypeAKP, iana.AlgorithmML_DSA_65, 0, NewSigner)
	key.RegisterSigner(iana.KeyTypeAKP, iana.AlgorithmML_DSA_87, 0, NewSigner)

	key.RegisterVerifier(iana.KeyTypeAKP, iana.AlgorithmML_DSA_44, 0, NewVerifier)
	key.RegisterVerifier(iana.KeyTypeAKP, iana.AlgorithmML_DSA_65, 0, NewVerifier)
	key.RegisterVerifier(iana.KeyTypeAKP, iana.AlgorithmML_DSA_87, 0, NewVerifier)
}
