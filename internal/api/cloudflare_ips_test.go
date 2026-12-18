package api

import (
	"net"
	"testing"
)

func TestCloudflareRanges(t *testing.T) {
	for _, ip := range []string{
		"173.245.48.0", "173.245.63.255", "103.21.244.1", "103.22.200.1",
		"103.31.4.1", "141.101.64.1", "108.162.192.1", "190.93.240.1",
		"188.114.96.1", "197.234.240.1", "198.41.128.1", "162.159.255.255",
		"104.16.0.0", "104.23.255.255", "104.24.0.0", "104.27.255.255",
		"172.71.255.255", "131.0.72.1", "::ffff:104.16.0.1",
		"2400:cb00::1", "2606:4700::1", "2803:f800::1", "2405:b500::1",
		"2405:8100::1", "2a06:98c0::", "2a06:98c7:ffff:ffff:ffff:ffff:ffff:ffff",
		"2c0f:f248::1",
	} {
		if !isCloudflareIP(ip) || !isCloudflarePeer(&net.TCPAddr{IP: net.ParseIP(ip), Port: 12345}) {
			t.Errorf("rejected Cloudflare address %q", ip)
		}
	}
	for _, ip := range []string{
		"173.245.47.255", "173.245.64.0", "104.15.255.255", "104.28.0.0",
		"172.72.0.0", "2a06:98bf:ffff:ffff:ffff:ffff:ffff:ffff", "2a06:98c8::",
		"::ffff:104.28.0.0", "127.0.0.1", "::1", "10.0.0.1", "192.0.2.1",
		"1.1.1.1", "2001:db8::1", "", "cloudflare.com", "104.16.0.1:443",
		"2606:4700::1%eth0", "::ffff:104.16.0.1%eth0", "104.16.0.1, 127.0.0.1",
	} {
		if isCloudflareIP(ip) || isCloudflarePeer(&net.TCPAddr{IP: net.ParseIP(ip), Port: 12345}) {
			t.Errorf("accepted unexpected address %q", ip)
		}
	}
}

func TestCloudflarePeerRequiresTCP(t *testing.T) {
	ip := net.ParseIP("104.16.0.1")
	if !isCloudflarePeer(&net.TCPAddr{IP: ip.To4(), Port: 12345}) {
		t.Fatal("rejected native IPv4 TCP peer")
	}
	for _, addr := range []net.Addr{
		nil, (*net.TCPAddr)(nil), &net.TCPAddr{}, &net.TCPAddr{IP: net.IP{104, 16}},
		&net.UDPAddr{IP: ip, Port: 12345}, &net.IPAddr{IP: ip},
		&net.TCPAddr{IP: ip, Zone: "eth0", Port: 12345},
	} {
		if isCloudflarePeer(addr) {
			t.Errorf("accepted invalid TCP peer %#v", addr)
		}
	}
}
