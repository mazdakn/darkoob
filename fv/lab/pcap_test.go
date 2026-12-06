package lab

import (
	"strings"
	"testing"
)

func TestBuildCaptureStarlarkConfig(t *testing.T) {
	tests := []struct {
		name     string
		cfg      captureConfig
		wantAll  []string
		wantNone []string
		wantErr  bool
	}{
		{
			name: "no filter with max packets",
			cfg: captureConfig{
				iface:      "any",
				snapLen:    65535,
				maxPackets: 10,
			},
			wantAll: []string{
				`io.afpacket("src", iface = "any", snaplen = 65535, max_packets = 10)`,
				`io.pcap("out", path = "/tmp/cap.pcap", snaplen = 65535, link_type = "raw", sync = True, max_packets = 10)`,
				`chain("capture", input = src, output = out)`,
			},
			wantNone: []string{"transform.filter"},
		},
		{
			name: "udp port filter",
			cfg: captureConfig{
				iface:      "eth0",
				snapLen:    1500,
				bpfFilter:  "udp port 51820",
				maxPackets: 5,
			},
			wantAll: []string{
				`io.afpacket("src", iface = "eth0", snaplen = 1500)`,
				`io.pcap("out", path = "/tmp/cap.pcap", snaplen = 1500, link_type = "raw", sync = True, max_packets = 5)`,
				`transform.filter("flt", default_action = "drop", rules = [`,
				`rule(proto = "udp", src_port = 51820, action = "accept")`,
				`rule(proto = "udp", dst_port = 51820, action = "accept")`,
				`chain("capture", input = src, transforms = [flt], output = out)`,
			},
		},
		{
			name: "icmp filter",
			cfg: captureConfig{
				iface:     "wg0",
				snapLen:   65535,
				bpfFilter: "icmp",
			},
			wantAll: []string{
				`rule(proto = ["icmp", "icmpv6"], action = "accept")`,
			},
		},
		{
			name: "port filter",
			cfg: captureConfig{
				iface:     "any",
				snapLen:   65535,
				bpfFilter: "port 443",
			},
			wantAll: []string{
				`rule(proto = ["udp", "tcp"], src_port = 443, action = "accept")`,
				`rule(proto = ["udp", "tcp"], dst_port = 443, action = "accept")`,
			},
		},
		{
			name: "host filter",
			cfg: captureConfig{
				iface:     "any",
				snapLen:   65535,
				bpfFilter: "host 10.100.0.1",
			},
			wantAll: []string{
				`rule(src_net = "10.100.0.1", action = "accept")`,
				`rule(dst_net = "10.100.0.1", action = "accept")`,
			},
		},
		{
			name: "invalid filter",
			cfg: captureConfig{
				iface:     "any",
				snapLen:   65535,
				bpfFilter: "vlan 100",
			},
			wantErr: true,
		},
		{
			name: "invalid port",
			cfg: captureConfig{
				iface:     "any",
				snapLen:   65535,
				bpfFilter: "udp port 70000",
			},
			wantErr: true,
		},
		{
			name: "invalid host",
			cfg: captureConfig{
				iface:     "any",
				snapLen:   65535,
				bpfFilter: "host not-an-ip",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildCaptureStarlarkConfig(&tc.cfg, "/tmp/cap.pcap")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for filter %q, got config:\n%s", tc.cfg.bpfFilter, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, want := range tc.wantAll {
				if !strings.Contains(got, want) {
					t.Errorf("expected config to contain %q, got:\n%s", want, got)
				}
			}
			for _, forbidden := range tc.wantNone {
				if strings.Contains(got, forbidden) {
					t.Errorf("expected config not to contain %q, got:\n%s", forbidden, got)
				}
			}
		})
	}
}
