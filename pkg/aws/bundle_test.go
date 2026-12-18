package aws

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCert(t *testing.T, cn string, isCA bool, parent *testCert) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCert{cert: parsed, key: key, pem: strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))}
}

func parsePEMCerts(t *testing.T, data []byte) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return certs
		}
		c, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, c)
		data = rest
	}
}

func TestBuildCertificateBundle(t *testing.T) {
	root := newTestCert(t, "root", true, nil)
	int1 := newTestCert(t, "int1", true, &root)
	int2 := newTestCert(t, "int2", true, &int1)
	leafFromRoot := newTestCert(t, "leaf-root", false, &root)
	leafFromInt1 := newTestCert(t, "leaf-int1", false, &int1)
	leafFromInt2 := newTestCert(t, "leaf-int2", false, &int2)

	tests := map[string]struct {
		leaf          testCert
		chain         string
		expectedLeafs []string
	}{
		"issued-by-root": {
			leaf:          leafFromRoot,
			chain:         root.pem,
			expectedLeafs: []string{"leaf-root"},
		},
		"one-intermediate": {
			leaf:          leafFromInt1,
			chain:         int1.pem + "\n" + root.pem,
			expectedLeafs: []string{"leaf-int1", "int1"},
		},
		"two-intermediates": {
			leaf:          leafFromInt2,
			chain:         int2.pem + "\n" + int1.pem + "\n" + root.pem,
			expectedLeafs: []string{"leaf-int2", "int2", "int1"},
		},
		"trailing-whitespace": {
			leaf:          leafFromInt1,
			chain:         int1.pem + "\n" + root.pem + "\n\n \n",
			expectedLeafs: []string{"leaf-int1", "int1"},
		},
		"crlf": {
			leaf:          leafFromInt1,
			chain:         int1.pem + "\r\n" + root.pem + "\r\n",
			expectedLeafs: []string{"leaf-int1", "int1"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tlsCrt, caCrt, err := buildCertificateBundle(tc.leaf.pem, tc.chain)
			require.NoError(t, err)

			bundle := parsePEMCerts(t, tlsCrt)
			var names []string
			for _, c := range bundle {
				names = append(names, c.Subject.CommonName)
			}
			assert.Equal(t, tc.expectedLeafs, names)

			cas := parsePEMCerts(t, caCrt)
			require.Len(t, cas, 1)
			assert.Equal(t, "root", cas[0].Subject.CommonName)
			assert.NoError(t, cas[0].CheckSignatureFrom(cas[0]))

			roots := x509.NewCertPool()
			roots.AddCert(cas[0])
			intermediates := x509.NewCertPool()
			for _, c := range bundle[1:] {
				intermediates.AddCert(c)
			}
			_, err = bundle[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
			assert.NoError(t, err)
		})
	}
}

func TestBuildCertificateBundleInvalidChain(t *testing.T) {
	leaf := newTestCert(t, "leaf", false, nil)
	for name, chain := range map[string]string{
		"empty":       "",
		"whitespace":  "\n\n",
		"not-pem":     "not a certificate",
		"wrong-block": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := buildCertificateBundle(leaf.pem, chain)
			assert.Error(t, err)
		})
	}
}
