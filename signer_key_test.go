package dsig_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/lestrrat-go/dsig"
	"github.com/stretchr/testify/require"
)

type testOpaqueSigner struct {
	crypto.Signer
	public any
	calls  *int
}

type recordingSigner struct {
	crypto.Signer
	opts   crypto.SignerOpts
	result []byte
	err    error
}

func (s *recordingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.opts = opts
	if s.err != nil || s.result != nil {
		return s.result, s.err
	}
	return s.Signer.Sign(r, digest, opts)
}

func TestRSAPSSSignerOptions(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer := &recordingSigner{Signer: key}
	message := []byte("PSS options")
	digest := sha256.Sum256(message)
	for _, sign := range []func() ([]byte, error){
		func() ([]byte, error) { return dsig.Sign(signer, dsig.RSAPSSWithSHA256, message, nil) },
		func() ([]byte, error) { return dsig.SignDigest(signer, dsig.RSAPSSWithSHA256, digest[:], nil) },
	} {
		sig, err := sign()
		require.NoError(t, err)
		opts, ok := signer.opts.(*rsa.PSSOptions)
		require.True(t, ok)
		require.Equal(t, crypto.SHA256, opts.Hash)
		require.Equal(t, rsa.PSSSaltLengthEqualsHash, opts.SaltLength)
		require.NoError(t, dsig.Verify(&key.PublicKey, dsig.RSAPSSWithSHA256, message, sig))
	}
}

func TestECDSASignerErrors(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sentinel := errors.New("signer failed")
	signer := &recordingSigner{Signer: key, err: sentinel}
	message := []byte("ECDSA errors")
	digest := sha256.Sum256(message)
	_, err = dsig.Sign(signer, dsig.ECDSAWithP256AndSHA256, message, nil)
	require.ErrorIs(t, err, sentinel)
	_, err = dsig.SignDigest(signer, dsig.ECDSAWithP256AndSHA256, digest[:], nil)
	require.ErrorIs(t, err, sentinel)
	_, err = dsig.SignECDSACryptoSigner(signer, message, crypto.SHA256, nil)
	require.ErrorIs(t, err, sentinel)
	signer.err = nil
	signer.result = []byte("invalid ASN.1")
	_, err = dsig.Sign(signer, dsig.ECDSAWithP256AndSHA256, message, nil)
	require.ErrorContains(t, err, "failed to unpack ASN1")
	_, err = dsig.SignDigest(signer, dsig.ECDSAWithP256AndSHA256, digest[:], nil)
	require.ErrorContains(t, err, "failed to unpack ASN1")
	_, err = dsig.SignECDSACryptoSigner(signer, message, crypto.SHA256, nil)
	require.ErrorContains(t, err, "failed to unpack ASN1")
}

func (s testOpaqueSigner) Public() crypto.PublicKey { return s.public }
func (s testOpaqueSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	*s.calls++
	return s.Signer.Sign(r, digest, opts)
}

func TestSignerFamilyAndPublicKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	message := []byte("family validation")
	digest := sha256.Sum256(message)

	for _, tc := range []struct {
		name        string
		alg         string
		signer      crypto.Signer
		public      any
		valuePublic any
		digest      bool
	}{
		{"RSA", dsig.RSAPKCS1v15WithSHA256, rsaKey, &rsaKey.PublicKey, rsaKey.PublicKey, true},
		{"ECDSA", dsig.ECDSAWithP256AndSHA256, ecKey, &ecKey.PublicKey, ecKey.PublicKey, true},
		{"EdDSA", dsig.EdDSA, edKey, edPub, edPub, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			signer := testOpaqueSigner{Signer: tc.signer, public: tc.valuePublic, calls: &calls}
			sig, err := dsig.Sign(signer, tc.alg, message, nil)
			require.NoError(t, err)
			require.NoError(t, dsig.Verify(tc.public, tc.alg, message, sig))
			require.NoError(t, dsig.Verify(tc.valuePublic, tc.alg, message, sig))
			require.NoError(t, dsig.Verify(signer, tc.alg, message, sig))
			if tc.digest {
				sig, err = dsig.SignDigest(signer, tc.alg, digest[:], nil)
				require.NoError(t, err)
				require.NoError(t, dsig.VerifyDigest(signer, tc.alg, digest[:], sig))
				require.NoError(t, dsig.VerifyDigest(tc.valuePublic, tc.alg, digest[:], sig))
			}
			before := calls
			bad := testOpaqueSigner{Signer: tc.signer, public: "wrong public key", calls: &calls}
			_, err = dsig.Sign(bad, tc.alg, message, nil)
			require.Error(t, err)
			if tc.digest {
				_, err = dsig.SignDigest(bad, tc.alg, digest[:], nil)
				require.Error(t, err)
			}
			require.Equal(t, before, calls)
		})
	}
}
