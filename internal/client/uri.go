package client

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ParseURI parses a single-line H2U connection URI:
//
//	h2u://<token>@<host>[:<port>][?udp_ip=...&sni=...&fp=auto&wnd=1024&hop_min=600&hop_max=1800&hop_mb=500&insecure=0&fallback=0][#name]
func ParseURI(raw, listen string) (Config, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Config{}, fmt.Errorf("invalid h2u URI: %w", err)
	}
	if u.Scheme != "h2u" {
		return Config{}, fmt.Errorf("unsupported URI scheme %q (expected h2u)", u.Scheme)
	}
	if u.Host == "" {
		return Config{}, errors.New("h2u URI missing host")
	}
	token := ""
	if u.User != nil {
		token = u.User.Username()
	}
	if token == "" {
		return Config{}, errors.New("h2u URI missing token (expected h2u://<token>@<host>)")
	}

	q := u.Query()
	scheme := "https"
	h2c := false
	if q.Get("h2c") == "1" || q.Get("h2c") == "true" {
		scheme = "http"
		h2c = true
	}

	cfg := Config{
		ServerURL:     fmt.Sprintf("%s://%s", scheme, u.Host),
		ServerUDPAddr: q.Get("udp_ip"),
		SNI:         q.Get("sni"),
		Fingerprint: q.Get("fp"),
		PSK:         token,
		H2C:         h2c,
		Listen:      listen,
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10808"
	}
	if q.Get("insecure") == "1" || q.Get("insecure") == "true" {
		cfg.Insecure = true
	}
	if q.Get("fallback") == "1" || q.Get("fallback") == "true" {
		cfg.ForceFallback = true
	}
	if v := q.Get("wnd"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.KCPWindow = n
		}
	}
	if v := q.Get("hop_min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.HopMinSec = n
		}
	}
	if v := q.Get("hop_max"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.HopMaxSec = n
		}
	}
	if v := q.Get("hop_mb"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.HopMB = n
		}
	}
	if v := q.Get("ds"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.DataShards = n
		}
	}
	if v := q.Get("ps"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.ParityShards = n
		}
	}
	return cfg, nil
}

// FormatURI builds a shareable h2u:// URI from server parameters and a user token.
func FormatURI(host string, port int, token, udpIP, sni, fp string, wnd int, name string) string {
	hostPort := host
	if port > 0 && port != 443 {
		hostPort = fmt.Sprintf("%s:%d", host, port)
	}
	q := url.Values{}
	if udpIP != "" {
		q.Set("udp_ip", udpIP)
	}
	if sni != "" && sni != host {
		q.Set("sni", sni)
	}
	if fp != "" && fp != "auto" {
		q.Set("fp", fp)
	}
	if wnd > 0 && wnd != 1024 {
		q.Set("wnd", strconv.Itoa(wnd))
	}
	u := url.URL{
		Scheme:   "h2u",
		User:     url.User(token),
		Host:     hostPort,
		RawQuery: q.Encode(),
		Fragment: name,
	}
	return u.String()
}
