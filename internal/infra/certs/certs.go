// Package certs makes the lab's certificates at run time: a CA that only this
// run trusts, and one server certificate for every name and address the
// targets and exits answer to. Nothing is stored between runs.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

const (
	validity   = 24 * time.Hour
	serialBits = 64
	publicMode = 0o644
	secretMode = 0o600
)

// Paths are the files Write creates.
type Paths struct {
	CA   string
	Cert string
	Key  string
}

// Write makes a CA and a server certificate for names and addrs, writes them
// to dir and returns their paths. The key files are readable by the owner
// only.
func Write(dir string, names []string, addrs []netip.Addr) (Paths, error) {
	paths := Paths{CA: filepath.Join(dir, "ca.pem"), Cert: filepath.Join(dir, "cert.pem"), Key: ""}
	paths.Key = filepath.Join(dir, "key.pem")

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return paths, fmt.Errorf("certs: CA key: %w", err)
	}

	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Pasadizo Lab run CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return paths, fmt.Errorf("certs: CA: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return paths, fmt.Errorf("certs: server key: %w", err)
	}

	leaf := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	for _, a := range addrs {
		leaf.IPAddresses = append(leaf.IPAddresses, a.AsSlice())
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return paths, fmt.Errorf("certs: server certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return paths, fmt.Errorf("certs: server key: %w", err)
	}

	return paths, writePEM([]pemFile{
		{paths.CA, "CERTIFICATE", caDER, publicMode},
		{paths.Cert, "CERTIFICATE", leafDER, publicMode},
		{paths.Key, "PRIVATE KEY", keyDER, secretMode},
	})
}

type pemFile struct {
	path, kind string
	der        []byte
	mode       os.FileMode
}

func writePEM(files []pemFile) error {
	for _, f := range files {
		err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.der}), f.mode)
		if err != nil {
			return fmt.Errorf("certs: %w", err)
		}
	}

	return nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}

	return n
}
