//go:build go1.27

package dsig_test

import (
	"crypto/mldsa"
	"testing"

	"github.com/lestrrat-go/dsig"
	"github.com/stretchr/testify/require"
)

func TestEdDSARejectsMLDSASigners(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	calls := 0
	for _, signer := range []any{key, testOpaqueSigner{Signer: key, public: key.Public(), calls: &calls}} {
		_, err := dsig.Sign(signer, dsig.EdDSA, []byte("wrong family"), nil)
		require.Error(t, err)
	}
	require.Zero(t, calls)
}
