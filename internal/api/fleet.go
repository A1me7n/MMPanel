package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"mmpanel/internal/store"
)

// Only an authenticated, explicit per-address request sends data to the
// location provider. Never resolve a user-supplied hostname or follow redirects.
func (a *API) hLocateFleet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP      string `json:"ip"`
		Consent bool   `json:"consent"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512)).Decode(&body); err != nil || !body.Consent {
		writeErr(w, 400, "请先确认将本次查询的公网 IP 发送至 ipwho.is")
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(body.IP))
	if err != nil || ip.Zone() != "" || !sourcePublic(ip) {
		writeErr(w, 400, "仅支持公网 IPv4 或 IPv6。域名或内网地址请手动选择城市")
		return
	}
	network, err := publicNetwork()
	if err != nil {
		writeErr(w, 502, "无法连接定位服务，请手动选择城市")
		return
	}
	loc, err := locateFleetIP(r.Context(), ip.Unmap(), network.publicRequest)
	if err != nil {
		writeErr(w, 502, "暂时无法定位，请稍后重试或手动选择城市")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "data": loc})
}

type fleetLocation struct {
	Location  string  `json:"location"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

func locateFleetIP(ctx context.Context, ip netip.Addr, send func(*http.Request) (*http.Response, error)) (fleetLocation, error) {
	var loc fleetLocation
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	url := "https://ipwho.is/" + ip.String() + "?fields=success,ip,country,city,latitude,longitude&lang=zh-CN"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return loc, err
	}
	resp, err := send(req)
	if err != nil {
		return loc, err
	}
	defer resp.Body.Close()
	var answer struct {
		Success   bool
		IP        string
		Country   string
		City      string
		Latitude  *float64
		Longitude *float64
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&answer) != nil || !answer.Success {
		return loc, errors.New("location lookup failed")
	}
	match, err := netip.ParseAddr(answer.IP)
	point := store.FleetSettings{Location: strings.TrimSpace(answer.Country + " " + answer.City), Latitude: answer.Latitude, Longitude: answer.Longitude}
	if err != nil || match.Unmap() != ip || point.Latitude == nil || point.Longitude == nil || !point.ValidLocation() {
		return loc, errors.New("invalid location response")
	}
	return fleetLocation{point.Location, *point.Latitude, *point.Longitude}, nil
}

// Each server gets one reminder per configured quota threshold, full quota,
// and renewal milestone. If MMPanel was offline, send only the closest one.
func (a *API) fleetNotices(now time.Time) ([]string, error) {
	all, err := a.st.FleetSummaries(now)
	if err != nil {
		return nil, err
	}
	var notices []string
	for id, f := range all {
		quota, expiry := f.QuotaNotice, f.ExpiryNotice
		var lines []string
		name := strings.Join(strings.Fields(f.Name), " ")
		if f.QuotaGiB > 0 && f.Threshold > 0 {
			limit := f.QuotaGiB << 30
			level := f.Threshold
			if f.Usage >= limit {
				level = 100
			}
			if f.Usage >= (limit*int64(level)+99)/100 {
				key := fmt.Sprintf("%d/%d/%s/%d", f.Start, f.QuotaGiB, f.Mode, level)
				if quota != key {
					quota = key
					lines = append(lines, fmt.Sprintf("「%.80s」本期主机流量 %.2f / %d GiB，达到 %d%%", name, float64(f.Usage)/(1<<30), f.QuotaGiB, level))
				}
			}
		}
		remaining := f.ExpiresAt - now.Unix()
		if remaining > 0 && remaining <= 7*86400 {
			for _, days := range []int64{1, 3, 7} {
				if remaining > days*86400 {
					continue
				}
				key := fmt.Sprintf("%d/%d", f.ExpiresAt, days)
				if expiry != key {
					expiry = key
					lines = append(lines, fmt.Sprintf("「%.80s」将于 %d 天内到期（%s）", name, days, time.Unix(f.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC")))
				}
				break
			}
		}
		if len(lines) == 0 {
			continue
		}
		ok, err := a.st.ClaimFleetNotice(id, quota, expiry)
		if err != nil {
			return notices, err
		}
		if ok {
			notices = append(notices, lines...)
		}
	}
	return notices, nil
}

func (a *API) checkFleetAlerts(now time.Time) {
	// A missing destination must not consume a reminder before setup.
	ch := a.channels()
	if ch.Resend == "" && ch.Wecom == "" && ch.Feishu == "" && a.st.GetSetting("webhook_url") == "" &&
		(a.st.GetSetting("tg_bot_token") == "" || a.st.GetSetting("tg_chat_id") == "") {
		return
	}
	notices, err := a.fleetNotices(now)
	if err != nil {
		log.Printf("VPS 提醒检查失败: %v", err)
	}
	for len(notices) > 0 {
		n := min(len(notices), 10)
		a.notify("MMPanel · VPS 流量与续费\n" + strings.Join(notices[:n], "\n"))
		notices = notices[n:]
	}
}
