package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCertificateAtomicity(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB().Close()
	cert := &Cert{Name: "test", Domain: "site.example.test", Source: "acme", Provider: "cloudflare", CertPEM: "original"}
	meta := &ACMEMeta{CertName: cert.Name, Domain: cert.Domain, Provider: cert.Provider, Creds: SavedCloudflareCredentials}
	if err = st.SaveCertificate(cert, nil, meta); err != nil {
		t.Fatal(err)
	}
	old, err := st.GetCertByName(cert.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec(`CREATE TRIGGER fail_acme BEFORE UPDATE ON acme_meta BEGIN SELECT RAISE(ABORT,'test'); END;`); err != nil {
		t.Fatal(err)
	}
	cert.CertPEM = "changed"
	if err = st.SaveCertificate(cert, old, meta); err == nil {
		t.Fatal("failure to write renewal credentials was ignored")
	}
	prev, err := st.GetCertByName(cert.Name)
	if err != nil || *prev != *old {
		t.Fatal("certificate update did not roll back")
	}
	if err = st.SaveCertificate(cert, old, nil); err != nil {
		t.Fatal(err)
	}
	if err = st.SaveCertificate(cert, old, nil); !errors.Is(err, ErrCertificateChanged) {
		t.Fatal("stale renewal overwrote newer certificate")
	}
	if err = st.DeleteCert(old.ID); err != nil {
		t.Fatal(err)
	}
	if m, err := st.GetACMEMeta(cert.Name); err == nil || m != nil {
		t.Fatal("deleted certificate retained renewal metadata")
	}
	if err = st.SaveCertificate(cert, prev, nil); !errors.Is(err, ErrCertificateChanged) {
		t.Fatal("stale renewal resurrected deleted certificate")
	}
}
