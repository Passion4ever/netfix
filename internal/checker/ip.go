package checker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func ipv4DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	return d.DialContext(ctx, "tcp4", addr)
}

func fetchChinaIP(ctx context.Context) (ip, location string) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext:       ipv4DialContext,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Timeout: 1600 * time.Millisecond, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://myip.ipip.net/json", nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}

	var data struct {
		Ret  string `json:"ret"`
		Data struct {
			IP       string   `json:"ip"`
			Location []string `json:"location"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", ""
	}
	ip = strings.TrimSpace(data.Data.IP)
	var parts []string
	for i, seg := range data.Data.Location {
		seg = strings.TrimSpace(seg)
		if seg == "" || (i == 0 && seg == "中国") {
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) > 3 {
		parts = parts[:3]
	}
	location = strings.Join(parts, " ")
	return ip, location
}

var countryCN = map[string]string{
	"US": "美国", "JP": "日本", "SG": "新加坡", "HK": "香港", "TW": "台湾",
	"KR": "韩国", "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰",
	"CA": "加拿大", "AU": "澳大利亚", "CN": "中国", "MY": "马来西亚",
}

func fetchGlobalIP(ctx context.Context, proxyURL *url.URL) (ip, location string, rttMs int64) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext:       ipv4DialContext,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Timeout: 2000 * time.Millisecond, Transport: tr}
	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return "", "", 0
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", 0
	}
	rttMs = time.Since(t0).Milliseconds()

	var data struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", "", 0
	}
	ip = strings.TrimSpace(data.IP)
	country := strings.TrimSpace(data.Country)
	if cn, ok := countryCN[country]; ok {
		country = cn
	}
	city := strings.TrimSpace(data.City)
	switch {
	case country != "" && city != "":
		location = country + " · " + city
	case country != "":
		location = country
	default:
		location = city
	}
	return ip, location, rttMs
}
