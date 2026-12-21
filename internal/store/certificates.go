package store

import (
	"database/sql"
	"errors"
	"strconv"
)

const SavedCloudflareCredentials = `{"cf_saved":"1"}`

var (
	ErrCertificateChanged = errors.New("同名证书已变更，请刷新列表并重新核对")
	ErrCertificateInUse   = errors.New("证书正在被主控、订阅、节点草稿或最近成功部署的配置使用，请先切换证书并完成部署")
)

func renewalKey(id int64) string {
	return "cert_renewal_" + strconv.FormatInt(id, 10)
}

// The scheduler uses the public leaf to compute the renewal window. Do not
// load any private keys or DNS credentials into a certificate list.
type CertificateRenewalInput struct {
	Cert
	Chain       []byte `json:"-"`
	State       string `json:"-"`
	HasMetadata bool   `json:"-"`
	MissingCF   bool   `json:"-"`
}

func (s *Store) CertificateRenewals(id int64) ([]CertificateRenewalInput, error) {
	rows, err := s.db.Query(`SELECT c.id,c.name,c.domain,c.source,c.provider,c.not_after,c.created_at,
		c.cert_pem,coalesce(p.value,''),m.cert_name IS NOT NULL,
		CASE WHEN m.provider='cloudflare' AND json_valid(m.creds)
			THEN coalesce(json_extract(m.creds,'$.cf_saved')='1',0)
				AND NOT EXISTS (SELECT 1 FROM settings WHERE key='cf_api_token' AND value<>'')
			ELSE 0 END
		FROM certs AS c
		LEFT JOIN settings AS p ON p.key='cert_renewal_' || c.id
		LEFT JOIN acme_meta AS m ON m.cert_name=c.name AND m.domain=c.domain AND m.provider=c.provider
		WHERE ?=0 OR c.id=? ORDER BY c.id`, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []CertificateRenewalInput
	for rows.Next() {
		var e CertificateRenewalInput
		if err := rows.Scan(&e.ID, &e.Name, &e.Domain, &e.Source, &e.Provider, &e.NotAfter, &e.CreatedAt,
			&e.Chain, &e.State, &e.HasMetadata, &e.MissingCF); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (s *Store) SetCertificateRenewal(id int64, state string) error {
	return s.SetSetting(renewalKey(id), state)
}

// SaveCertificate compares the previously inspected version inside the write
// transaction. A slow ACME request must not undo a deletion or newer upload.
// An upload removes any previous renewal credentials for this alias.
func (s *Store) SaveCertificate(c, expected *Cert, meta *ACMEMeta) error {
	if meta != nil && (meta.CertName != c.Name || meta.Domain != c.Domain || meta.Provider != c.Provider) {
		return errors.New("证书和续期信息不匹配")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	previous, err := getCertByName(tx, c.Name)
	if err != nil {
		return err
	}
	if (previous == nil) != (expected == nil) || (previous != nil && *previous != *expected) {
		return ErrCertificateChanged
	}
	if err := upsertCert(tx, c); err != nil {
		return err
	}
	if previous != nil && (c.Source == "upload" || meta != nil) {
		// A fresh order or upload replaces the old renewal policy and history.
		if _, err = tx.Exec("DELETE FROM settings WHERE key=?", renewalKey(previous.ID)); err != nil {
			return err
		}
	}
	switch {
	case c.Source == "upload":
		_, err = tx.Exec("DELETE FROM acme_meta WHERE cert_name=?", c.Name)
	case meta != nil:
		err = saveACMEMeta(tx, meta)
	case previous == nil || previous.Source != c.Source || previous.Provider != c.Provider || previous.Domain != c.Domain:
		return errors.New("缺少证书续期信息")
	default:
		// Automatic renewal leaves the existing metadata untouched. Token rotation
		// can commit during issuance and its reference must not be overwritten.
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteCert(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	if err := tx.QueryRow("SELECT name FROM certs WHERE id=?", id).Scan(&name); err != nil {
		return err
	}
	// A node may already have been removed from the draft but still be running.
	var referenced bool
	err = tx.QueryRow(`WITH sources(params) AS (
    SELECT params FROM inbounds
    UNION ALL
    SELECT json_extract(node.value,'$.params')
    FROM server_deployments AS d, json_each(d.snapshot,'$.inbounds') AS node
   )
   SELECT EXISTS(SELECT 1 FROM settings WHERE key IN ('tls_cert_name','subscription_tls_cert') AND value=?)
   OR EXISTS(SELECT 1 FROM sources, json_each(CASE WHEN json_valid(params) THEN params ELSE '{}' END) AS param
     WHERE lower(param.key)='cert_name' AND param.value=?)`, name, name).Scan(&referenced)
	if err != nil {
		return err
	}
	if referenced {
		return ErrCertificateInUse
	}
	if _, err = tx.Exec("DELETE FROM acme_meta WHERE cert_name=?", name); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM certs WHERE id=?", id); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM settings WHERE key=?", renewalKey(id)); err != nil {
		return err
	}
	return tx.Commit()
}

// SetCFToken migrates legacy quick-issue copies of the old token before it is
// rotated or unlinked. Keep credentials for unrelated DNS accounts intact.
func (s *Store) SetCFToken(token, verifiedAt string) error {
	return s.SetCFTokenWithAudit(token, verifiedAt, SecurityEvent{})
}

func (s *Store) SetCFTokenWithAudit(token, verifiedAt string, event SecurityEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	if err = tx.QueryRow("SELECT value FROM settings WHERE key='cf_api_token'").Scan(&old); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM acme_meta WHERE provider='cloudflare' AND NOT EXISTS
    (SELECT 1 FROM certs WHERE certs.name=acme_meta.cert_name AND certs.source='acme' AND certs.provider='cloudflare')`); err != nil {
		return err
	}
	if old != "" {
		if _, err = tx.Exec(`UPDATE acme_meta SET creds=? WHERE provider='cloudflare'
   AND CASE WHEN json_valid(creds) THEN
    json_extract(creds,'$.CLOUDFLARE_DNS_API_TOKEN')=? AND (SELECT COUNT(*) FROM json_each(creds))=1
   ELSE 0 END`, SavedCloudflareCredentials, old); err != nil {
			return err
		}
	}
	if token == "" {
		verifiedAt = ""
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ('cf_api_token',?),('cf_token_verified_at',?)
   ON CONFLICT(key) DO UPDATE SET value=excluded.value`, token, verifiedAt); err != nil {
		return err
	}
	return commitWithAudit(tx, event)
}
