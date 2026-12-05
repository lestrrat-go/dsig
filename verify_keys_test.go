package dsig_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/lestrrat-go/dsig"
	"github.com/stretchr/testify/require"
)

type publicKeySigner struct {
	crypto.Signer
	public any
}

func (s publicKeySigner) Public() crypto.PublicKey { return s.public }

func TestVerificationSignerPublicKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	message := []byte("verification keys")
	digest := sha256.Sum256(message)

	for _, tc := range []struct {
		name    string
		alg     string
		key     crypto.Signer
		pointer any
		value   any
	}{
		{"RSA", dsig.RSAPKCS1v15WithSHA256, rsaKey, &rsaKey.PublicKey, rsaKey.PublicKey},
		{"ECDSA", dsig.ECDSAWithP256AndSHA256, ecKey, &ecKey.PublicKey, ecKey.PublicKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := dsig.Sign(tc.key, tc.alg, message, nil)
			require.NoError(t, err)
			for _, pub := range []any{tc.pointer, tc.value} {
				signer := publicKeySigner{Signer: tc.key, public: pub}
				require.NoError(t, dsig.Verify(signer, tc.alg, message, sig))
				require.NoError(t, dsig.VerifyDigest(signer, tc.alg, digest[:], sig))
			}
			require.Error(t, dsig.Verify(tc.value, tc.alg, message, sig))
			require.Error(t, dsig.VerifyDigest(tc.value, tc.alg, digest[:], sig))
		})
	}

	bad := publicKeySigner{Signer: rsaKey, public: "wrong"}
	require.EqualError(t, dsig.Verify(bad, dsig.RSAPKCS1v15WithSHA256, message, nil),
		"dsig.Verify: failed to retrieve rsa.PublicKey out of crypto.Signer dsig_test.publicKeySigner")
	require.EqualError(t, dsig.VerifyDigest(bad, dsig.RSAPKCS1v15WithSHA256, digest[:], nil),
		"dsig.VerifyDigest: failed to retrieve rsa.PublicKey out of crypto.Signer dsig_test.publicKeySigner")
	require.EqualError(t, dsig.Verify(bad, dsig.ECDSAWithP256AndSHA256, message, nil),
		"dsig.VerifyECDSACryptoSigner: expected *ecdsa.PublicKey, got string")
	require.EqualError(t, dsig.VerifyDigest(bad, dsig.ECDSAWithP256AndSHA256, digest[:], nil),
		"dsig.VerifyDigest: expected *ecdsa.PublicKey from crypto.Signer, got string")
}
