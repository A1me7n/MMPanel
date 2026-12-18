package main

import (
	"archive/zip"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type agentExt struct {
	Name    string   `json:"name"`
	Bin     string   `json:"bin"`
	BinURL  string   `json:"bin_url"`
	Conf    string   `json:"conf"`
	ConfExt string   `json:"conf_ext"`
	Args    []string `json:"args"`
}

func unitName(name string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, name)
	return "mmpanel-ext-" + safe
}

func downloadTo(url, dst string) error {
	cl := &http.Client{Timeout: 120 * time.Second}
	resp, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	tmp := dst + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	return os.Rename(tmp, dst)
}

// ensureExtBinary 下载并安装外部二进制（支持 zip 或裸二进制）
func ensureExtBinary(p agentExt) (string, error) {
	binPath := filepath.Join("/usr/local/bin", p.Bin)
	if st, err := os.Stat(binPath); err == nil && st.Mode()&0o111 != 0 {
		return binPath, nil
	}
	if p.BinURL == "" {
		return "", fmt.Errorf("找不到二进制 %s 且没有下载地址", p.Bin)
	}
	tmp, err := os.MkdirTemp("", "mmext-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	dl := filepath.Join(tmp, "pkg")
	if err := downloadTo(p.BinURL, dl); err != nil {
		return "", fmt.Errorf("下载 %s 失败: %v", p.Bin, err)
	}
	data, _ := os.ReadFile(dl)
	// zip?
	if len(data) > 4 && data[0] == 'P' && data[1] == 'K' {
		zr, err := zip.OpenReader(dl)
		if err != nil {
			return "", fmt.Errorf("zip 解析失败: %v", err)
		}
		defer zr.Close()
		var chosen *zip.File
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			base := filepath.Base(f.Name)
			if base == p.Bin || strings.HasPrefix(base, "snell-server") {
				chosen = f
				break
			}
			if chosen == nil {
				chosen = f
			}
		}
		if chosen == nil {
			return "", fmt.Errorf("zip 里找不到可执行文件")
		}
		rc, _ := chosen.Open()
		out, _ := os.Create(binPath + ".new")
		if _, err := io.Copy(out, rc); err != nil {
			rc.Close()
			out.Close()
			os.Remove(binPath + ".new")
			return "", err
		}
		rc.Close()
		out.Close()
	} else {
		if err := os.WriteFile(binPath+".new", data, 0o755); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(binPath+".new", 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(binPath+".new", binPath); err != nil {
		return "", err
	}
	return binPath, nil
}

// applyExt 管理外部进程协议（snell / shadow-tls）
func applyExt(procs []agentExt) (string, error) {
	if len(procs) == 0 {
		return "", nil
	}
	var msgs, errs []string
	if err := os.MkdirAll("/etc/mmpanel", 0o755); err != nil {
		return "", err
	}
	for _, p := range procs {
		binPath, err := ensureExtBinary(p)
		if err != nil {
			errs = append(errs, p.Name+": "+err.Error())
			continue
		}
		confPath := ""
		if p.Conf != "" {
			ext := p.ConfExt
			if ext == "" {
				ext = "conf"
			}
			confPath = filepath.Join("/etc/mmpanel", strings.ReplaceAll(p.Name, "/", "_")+"."+ext)
			if err := os.WriteFile(confPath, []byte(p.Conf), 0o600); err != nil {
				errs = append(errs, p.Name+": 写配置失败 "+err.Error())
				continue
			}
		}
		args := make([]string, 0, len(p.Args))
		for _, a := range p.Args {
			args = append(args, strings.ReplaceAll(a, "{CONF}", confPath))
		}
		unit := unitName(p.Name)
		unitFile := "/etc/systemd/system/" + unit + ".service"
		unitText := fmt.Sprintf(`[Unit]
Description=MMPanel ext %s
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=%s %s
Restart=always
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
`, p.Name, binPath, strings.Join(args, " "))
		if err := os.WriteFile(unitFile, []byte(unitText), 0o644); err != nil {
			errs = append(errs, p.Name+": 写 unit 失败 "+err.Error())
			continue
		}
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		if out, err := exec.Command("systemctl", "enable", unit).CombinedOutput(); err != nil {
			errs = append(errs, p.Name+": enable 失败 "+tail(string(out), 150))
			continue
		}
		if out, err := exec.Command("systemctl", "restart", unit).CombinedOutput(); err != nil {
			errs = append(errs, p.Name+": 启动失败 "+tail(string(out), 150))
			continue
		}
		msgs = append(msgs, "外部进程 "+p.Name+" 已启动")
	}
	if len(errs) > 0 {
		return strings.Join(msgs, "；"), fmt.Errorf("%s", strings.Join(errs, "；"))
	}
	return strings.Join(msgs, "；"), nil
}
