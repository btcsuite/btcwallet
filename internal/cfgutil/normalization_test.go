// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package cfgutil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNormalizeIPv6Addresses checks that a bracketed IPv6 literal without a
// port gets the same default port as a bare literal, so duplicates collapse.
func TestNormalizeIPv6Addresses(t *testing.T) {
	t.Parallel()

	addrs, err := NormalizeAddresses([]string{
		"[::1]", "::1", "[::1]:8334", "[::1]:18334", "[fe80::1%en0]",
	}, "8334")
	require.NoError(t, err)
	require.Equal(t, []string{
		"[::1]:8334", "[::1]:18334", "[fe80::1%en0]:8334",
	}, addrs)

	for _, invalid := range []string{"[::1", "::1]", "[[::1]]"} {
		_, err := NormalizeAddress(invalid, "8334")
		require.Error(t, err, invalid)
	}
}
