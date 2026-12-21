package api

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"mmpanel/internal/store"
)

// The header is optional and untrusted. Preserve zero versus unknown, ignore
// duplicate or malformed fields and never persist the raw header.
func sourceUserinfo(headers []string, now int64) store.SourceUsage {
	var u store.SourceUsage
	values := map[string]*int64{}
	for _, header := range headers {
		for _, pair := range strings.Split(header, ";") {
			k, v, ok := strings.Cut(pair, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			if !ok || (k != "upload" && k != "download" && k != "total" && k != "expire") {
				continue
			}
			_, duplicate := values[k]
			values[k] = nil
			num, err := strconv.ParseUint(strings.TrimSpace(v), 10, 63)
			if err != nil || duplicate {
				continue
			}
			n := int64(num)
			values[k] = &n
		}
	}
	u.Upload, u.Download, u.Total = values["upload"], values["download"], values["total"]
	if v := values["expire"]; v != nil && *v <= 253402300799 {
		u.Expire = *v
	}
	if u.Upload != nil && u.Download != nil && *u.Upload <= math.MaxInt64-*u.Download {
		used := *u.Upload + *u.Download
		u.Used = &used
		if u.Total != nil && *u.Total > 0 {
			remaining := max(*u.Total-used, 0)
			u.Remaining = &remaining
		}
	}
	if u.Upload != nil || u.Download != nil || u.Total != nil || u.Expire > 0 {
		u.CollectedAt = now
	}
	return u
}

// Never count upstream traffic against the panel's subscription quotas.
// Missing data is not a recovery. Send once when a threshold is crossed,
// again on exhaustion/expiry, and re-arm when a valid reading recovers.
func sourceNotice(x *store.SubscriptionSource, now int64) (store.SourceNotice, []string) {
	prev := x.Notified
	next := prev
	var notices []string
	u := x.Usage
	if x.Alerts.ExpireDays == 0 {
		next.Expiry, next.Expired = 0, false
	} else if u != nil && u.Expire > 0 {
		warn := u.Expire-now <= int64(x.Alerts.ExpireDays)*86400
		next.Expiry, next.Expired = 0, false
		if warn {
			next.Expiry, next.Expired = u.Expire, u.Expire <= now
			if prev.Expiry != u.Expire || next.Expired && !prev.Expired {
				msg := "上游套餐已到期"
				if !next.Expired {
					msg = fmt.Sprintf("上游套餐将在 %d 小时内到期", (u.Expire-now+3599)/3600)
				}
				notices = append(notices, msg)
			}
		}
	}
	if x.Alerts.UsedPercent == 0 {
		next.Quota, next.Exhausted = false, false
	} else if u != nil && u.Total != nil && *u.Total == 0 {
		next.Quota, next.Exhausted = false, false
	} else if u != nil && u.Total != nil && *u.Total > 0 && u.Used != nil {
		total, used, p := *u.Total, *u.Used, int64(x.Alerts.UsedPercent)
		// Integer ceiling without overflowing when the source reports MaxInt64.
		next.Quota = used >= total/100*p+(total%100*p+99)/100
		next.Exhausted = used >= total
		if next.Quota && !prev.Quota || next.Exhausted && !prev.Exhausted {
			msg := "上游流量已用尽"
			if !next.Exhausted {
				msg = fmt.Sprintf("上游流量已用 %.1f%%，提醒阈值 %d%%", float64(used)/float64(total)*100, p)
			}
			notices = append(notices, msg)
		}
	}
	return next, notices
}

// Called under the per-source lock, even for manual-only subscriptions. Save
// before delivery so a restart cannot replay the same warning every minute.
func (a *API) claimSourceNotice(x *store.SubscriptionSource, now int64) string {
	if !x.Enabled {
		return ""
	}
	next, messages := sourceNotice(x, now)
	if next == x.Notified || len(messages) > 0 && len(a.notificationTargets()) == 0 {
		return ""
	}
	x.Notified = next
	if a.persistSource(x, nil) != nil || len(messages) == 0 {
		return ""
	}
	return fmt.Sprintf("「%s」%s", x.Name, strings.Join(messages, "，"))
}
