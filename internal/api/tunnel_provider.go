package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// Only this reference is needed to manage the dedicated tunnel. Cloudflare
// may also send connector credentials, connection IPs and account metadata.
type tunnelRef struct {
	ID        string `json:"id"`
	AccountID string `json:"account_id"`
	ZoneID    string `json:"zone_id"`
	Name      string `json:"name"`
}

var tunnelIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validTunnelID(id string) bool {
	return tunnelIDPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func tunnelAccount(ctx context.Context, token, zoneID string) (string, error) {
	if !cfID.MatchString(zoneID) {
		return "", errors.New("请选择有效的 Cloudflare 区域")
	}
	var zone struct {
		cfZone
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
	}
	_, err := cfCall(ctx, token, http.MethodGet, "/zones/"+zoneID, nil, &zone)
	if errors.Is(err, cfPermissionDenied) {
		return "", errors.New("请检查 API 令牌是否有效，并为所选域名授予区域读取权限（Zone Read）")
	}
	if err != nil {
		return "", err
	}
	if zone.ID != zoneID || !cfID.MatchString(zone.Account.ID) {
		return "", errors.New("无法确认区域所属的 Cloudflare 账户，请检查区域读取权限")
	}
	return zone.Account.ID, nil
}

// Build paths only from validated IDs, including when restoring a reference
// from storage. Never follow an upstream URL to obtain a connector token.
func cfTunnelCall(ctx context.Context, token, method string, t tunnelRef, suffix string, body, result any) error {
	if !cfID.MatchString(t.AccountID) {
		return errors.New("Cloudflare 账户标识无效")
	}
	path := "/accounts/" + t.AccountID + "/cfd_tunnel"
	if method != http.MethodPost {
		if !validTunnelID(t.ID) {
			return errors.New("Tunnel 标识无效，请核对专用隧道")
		}
		path += "/" + t.ID + suffix
	}
	_, err := cfCall(ctx, token, method, path, body, result)
	if errors.Is(err, cfPermissionDenied) {
		return errors.New("请检查 API 令牌是否有效，并为域名所属账户授予 Cloudflare Tunnel 编辑权限（Cloudflare Tunnel Write）")
	}
	return err
}

type cloudflareTunnel struct {
	ID           string  `json:"id"`
	Account      string  `json:"account_tag"`
	Name         string  `json:"name"`
	Source       string  `json:"config_src"`
	RemoteConfig *bool   `json:"remote_config"`
	DeletedAt    *string `json:"deleted_at"`
	Status       string  `json:"status"`
}

func (r cloudflareTunnel) check(t tunnelRef) error {
	if !validTunnelID(r.ID) || !strings.EqualFold(t.ID, r.ID) || r.Account != t.AccountID {
		return errors.New("Cloudflare 返回的隧道与所选账户或隧道标识不匹配")
	}
	if r.DeletedAt != nil {
		return errors.New("专用 Tunnel 已被删除，请到 Cloudflare 核对")
	}
	// Older responses may only contain remote_config. A conflicting
	// indication of local management should never authorize a remote PUT.
	remote := r.Source == "cloudflare"
	if r.Source == "" && r.RemoteConfig != nil {
		remote = *r.RemoteConfig
	}
	if !remote || r.RemoteConfig != nil && !*r.RemoteConfig {
		return errors.New("无法确认此 Tunnel 由 Cloudflare 远程管理")
	}
	return nil
}

func createTunnel(ctx context.Context, token, accountID, zoneID, name string) (tunnelRef, error) {
	if !cfID.MatchString(zoneID) || name == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, "\r\n\x00") {
		return tunnelRef{}, errors.New("请核对区域和隧道名称")
	}
	t := tunnelRef{AccountID: accountID, ZoneID: zoneID, Name: name}
	var result cloudflareTunnel
	body := map[string]string{"name": name, "config_src": "cloudflare"}
	if err := cfTunnelCall(ctx, token, http.MethodPost, t, "", body, &result); err != nil {
		return tunnelRef{}, err
	}
	t.ID = result.ID
	if err := result.check(t); err != nil {
		return tunnelRef{}, err
	}
	if result.Name != name {
		return tunnelRef{}, cfBadResponse
	}
	return t, nil
}

func tunnelState(ctx context.Context, token string, t tunnelRef) (string, error) {
	var result cloudflareTunnel
	if err := cfTunnelCall(ctx, token, http.MethodGet, t, "", nil, &result); err != nil {
		return "", err
	}
	if err := result.check(t); err != nil {
		return "", err
	}
	switch result.Status {
	case "healthy", "degraded", "down", "inactive":
		return result.Status, nil
	default:
		return "", cfBadResponse
	}
}

func tunnelConnectorToken(ctx context.Context, token string, t tunnelRef) (string, error) {
	var encoded string
	if err := cfTunnelCall(ctx, token, http.MethodGet, t, "/token", nil, &encoded); err != nil {
		return "", err
	}
	if len(encoded) > 8192 || strings.ContainsAny(encoded, "\r\n") {
		return "", cfBadResponse
	}
	if !validConnectorToken(encoded, t.AccountID, t.ID) {
		return "", errors.New("无法确认连接令牌属于当前 Tunnel，请重新获取")
	}
	return encoded, nil
}

// Check the account when fetching a new credential. On a local restart the
// tunnel UUID must still match the controller's current database.
func validConnectorToken(encoded, account, id string) bool {
	if !validTunnelID(id) || len(encoded) > 8192 || strings.ContainsAny(encoded, "\r\n") {
		return false
	}
	var wire struct {
		Account string `json:"a"`
		ID      string `json:"t"`
		Secret  []byte `json:"s"`
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	return err == nil && json.Unmarshal(data, &wire) == nil && cfID.MatchString(wire.Account) &&
		(account == "" || wire.Account == account) && strings.EqualFold(wire.ID, id) && len(wire.Secret) > 0
}

type tunnelConfigResult struct {
	ID      string          `json:"tunnel_id"`
	Source  string          `json:"source"`
	Version *int64          `json:"version"`
	Config  json.RawMessage `json:"config"`
}

func (result tunnelConfigResult) validFor(t tunnelRef) bool {
	return strings.EqualFold(result.ID, t.ID) && (result.Source == "" || result.Source == "cloudflare") &&
		result.Version != nil && *result.Version >= 0
}

func readTunnelConfig(ctx context.Context, token string, t tunnelRef) (json.RawMessage, int64, error) {
	var result tunnelConfigResult
	if err := cfTunnelCall(ctx, token, http.MethodGet, t, "/configurations", nil, &result); err != nil {
		return nil, 0, err
	}
	if !result.validFor(t) {
		return nil, 0, cfBadResponse
	}
	// Cloudflare can initialize a remote tunnel with version 0 and a null
	// configuration. Never treat a failed GET as permission to replace rules.
	if *result.Version == 0 && bytes.Equal(result.Config, []byte("null")) {
		return json.RawMessage(`{}`), 0, nil
	}
	if len(result.Config) == 0 || result.Config[0] != '{' {
		return nil, 0, cfBadResponse
	}
	return result.Config, *result.Version, nil
}

func putTunnelConfig(ctx context.Context, token string, t tunnelRef, config json.RawMessage) error {
	config = bytes.TrimSpace(config)
	if !json.Valid(config) || config[0] != '{' {
		return errors.New("隧道配置格式无效，请重新预览")
	}
	var result tunnelConfigResult
	body := map[string]json.RawMessage{"config": config}
	if err := cfTunnelCall(ctx, token, http.MethodPut, t, "/configurations", body, &result); err != nil {
		return err
	}
	if !result.validFor(t) || len(result.Config) == 0 || result.Config[0] != '{' {
		return errors.New("隧道配置回执与预期不符，请重新读取后核对")
	}
	return nil
}
