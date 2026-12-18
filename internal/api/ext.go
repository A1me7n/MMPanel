package api

import (
	"fmt"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

// extProc 一个由 agent 托管的外部进程协议（snell / shadowtls）
type extProc struct {
	Name    string   `json:"name"`
	Bin     string   `json:"bin"`
	BinURL  string   `json:"bin_url"`
	Conf    string   `json:"conf"`
	ConfExt string   `json:"conf_ext"`
	Args    []string `json:"args"`
}

const (
	snellV4URL     = "https://dl.nssurge.com/snell/snell-server-v4.1.1-linux-amd64.zip"
	snellV5URL     = "https://dl.nssurge.com/snell/snell-server-v5.0.0-linux-amd64.zip"
	shadowTLSDarwin = "https://github.com/ihciah/shadow-tls/releases/download/v0.2.25/shadow-tls-x86_64-unknown-linux-musl"
)

func snellConf(name string, port int, psk string, ver int) string {
	v := ""
	if ver >= 5 {
		v = fmt.Sprintf("version = %d\n", ver)
	}
	return fmt.Sprintf("[snell-server]\nlisten = 0.0.0.0:%d\npsk = %s\n%sipv6 = false\nobfs = off\n", port, psk, v)
}

// buildExtProcs 把 snell / shadowtls 入站转成外部进程配置
func buildExtProcs(list []store.Inbound, specs map[int64]xray.InboundSpec) []extProc {
	var out []extProc
	for _, in := range list {
		if !in.Enabled {
			continue
		}
		sp := specs[in.ID]
		switch in.Protocol {
		case "snell", "snell5":
			ver := 4
			if in.Protocol == "snell5" {
				ver = 5
			}
			bin, url := "snell-server", snellV4URL
			if ver == 5 {
				bin, url = "snell-server-v5", snellV5URL
			}
			out = append(out, extProc{
				Name: in.Name, Bin: bin, BinURL: url,
				Conf: snellConf(in.Name, in.Port, sp.Password, ver), ConfExt: "conf",
				Args: []string{"-c", "{CONF}"},
			})
		case "shadowtls":
			ver := 4
			bin, url := "snell-server", snellV4URL
			backendPort := in.Port + 1
			out = append(out, extProc{
				Name: in.Name + "-snell", Bin: bin, BinURL: url,
				Conf: snellConf(in.Name, backendPort, sp.Password, ver), ConfExt: "conf",
				Args: []string{"-c", "{CONF}"},
			})
			out = append(out, extProc{
				Name: in.Name, Bin: "shadow-tls", BinURL: shadowTLSDarwin, ConfExt: "conf", Conf: "",
				Args: []string{"--v3", "server", "--listen", fmt.Sprintf("0.0.0.0:%d", in.Port),
					"--server", fmt.Sprintf("127.0.0.1:%d", backendPort), "--tls", defaultSnI(sp.SNI) + ":443", "--password", sp.UUID},
			})
		}
	}
	return out
}

func defaultSnI(s string) string {
	if s == "" {
		return "www.microsoft.com"
	}
	return s
}

var _ = strings.TrimSpace
