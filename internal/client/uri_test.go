package client

import "testing"

func TestURIFormatAndParse(t *testing.T) {
	uri := FormatURI("ch.example.com", 443, "tok123abc", "198.51.100.10", "", "firefox", 512, "router-home")
	cfg, err := ParseURI(uri, "127.0.0.1:10808")
	if err != nil {
		t.Fatalf("ParseURI(%q) failed: %v", uri, err)
	}
	if cfg.ServerURL != "https://ch.example.com" {
		t.Fatalf("ServerURL=%q", cfg.ServerURL)
	}
	if cfg.PSK != "tok123abc" || cfg.ServerUDPAddr != "198.51.100.10" || cfg.Fingerprint != "firefox" || cfg.KCPWindow != 512 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if cfg.Listen != "127.0.0.1:10808" {
		t.Fatalf("Listen=%q", cfg.Listen)
	}
}
