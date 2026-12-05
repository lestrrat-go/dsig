//go:build go1.27

package dsig_test

import (
	"crypto"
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

func TestMLDSAOpaqueSignerOptionsAndVerification(t *testing.T) {
	for _, tc := range []struct {
		params    mldsa.Parameters
		algorithm string
		other     string
	}{
		{mldsa.MLDSA44(), dsig.MLDSA44, dsig.MLDSA65},
		{mldsa.MLDSA65(), dsig.MLDSA65, dsig.MLDSA87},
		{mldsa.MLDSA87(), dsig.MLDSA87, dsig.MLDSA44},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err)
			signer := &recordingSigner{Signer: key}
			message := []byte("opaque ML-DSA options")
			sig, err := dsig.Sign(signer, tc.algorithm, message, nil)
			require.NoError(t, err)
			opts, ok := signer.opts.(*mldsa.Options)
			require.True(t, ok)
			require.NotNil(t, opts)
			require.Empty(t, opts.Context)
			require.NoError(t, dsig.Verify(signer, tc.algorithm, message, sig))
			require.ErrorContains(t, dsig.Verify(signer, tc.other, message, sig), "parameter set mismatch")

			context := &mldsa.Options{Context: "test"}
			sig, err = dsig.SignWithOpts(signer, tc.algorithm, message, context, nil)
			require.NoError(t, err)
			require.Same(t, context, signer.opts)
			require.NoError(t, dsig.VerifyWithOpts(signer, tc.algorithm, message, sig, context))
			require.Error(t, dsig.Verify(signer, tc.algorithm, message, sig))
			_, err = dsig.SignWithOpts(signer, tc.algorithm, message, crypto.SHA256, nil)
			require.Error(t, err)
		})
	}
}
