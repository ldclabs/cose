// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package iana

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHeaderParameterCountersignature0V2(t *testing.T) {
	assert.Equal(t, 12, HeaderParameterCountersignature0V2)
	assert.NotEqual(t, HeaderParameterCountersignatureV2, HeaderParameterCountersignature0V2)
}
