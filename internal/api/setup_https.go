package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Keep the bootstrap identity separate from the certificate library and
// database exports. A restart must not silently change a pinned fingerprint.
func setupCertificate(dbPath string) (*tls.Config, string, error) {
	dir := filepath.Join(filepath.Dir(dbPath), ".setup-https")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, "", err
	}
	private := func(fi os.FileInfo) bool { return runtime.GOOS == "windows" || fi.Mode().Perm()&0077 == 0 }
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || !private(fi) {
		return nil, "", errors.New("请检查临时 HTTPS 目录及访问权限")
	}
	path := filepath.Join(dir, "certificate.pem")
	var pair tls.Certificate
	fi, err := os.Lstat(path)
	if err == nil {
		if !fi.Mode().IsRegular() || !private(fi) || fi.Size() > 64<<10 {
			return nil, "", errors.New("请检查临时 HTTPS 证书文件及访问权限")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, "", err
		}
		pair, err = setupKeyPair(raw)
		if err != nil {
			return nil, "", errors.New("无法读取已有临时 HTTPS 证书")
		}
	} else if !os.IsNotExist(err) {
		return nil, "", err
	}
	now := time.Now()
	if pair.Leaf == nil || !now.Before(pair.Leaf.NotAfter) {
		pair, err = newSetupCertificate(path, now)
		if err != nil {
			return nil, "", err
		}
	}
	if now.Before(pair.Leaf.NotBefore) {
		return nil, "", errors.New("临时 HTTPS 证书尚未生效，请检查主控时间")
	}
	digest := sha256.Sum256(pair.Certificate[0])
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	return cfg, hex.EncodeToString(digest[:]), nil
}

func setupKeyPair(raw []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(raw, raw)
	if err == nil && pair.Leaf == nil { // GODEBUG=x509keypairleaf=0
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	}
	return pair, err
}

func newSetupCertificate(path string, now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "MMPanel setup"},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(30 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	// Include directly assigned public IPs without contacting an IP lookup
	// service or publishing private interface addresses.
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			template.IPAddresses = append(template.IPAddresses, n.IP)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	f, err := os.CreateTemp(filepath.Dir(path), ".cert-")
	if err != nil {
		return tls.Certificate{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	return setupKeyPair(raw)
}
