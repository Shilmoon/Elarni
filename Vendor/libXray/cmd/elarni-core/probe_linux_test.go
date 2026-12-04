//go:build linux

package main

import (
	"encoding/json"
	"net/url"
	"testing"
)

func TestLinuxProbeConfigRejectsPrivilegedPorts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		proxy  string
	}{
		{
			name:   "socks port 80",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":80}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:80",
		},
		{
			name:   "http port 443",
			config: `{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":443}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "http://127.0.0.1:443",
		},
		{
			name:   "socks port 1023",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1023}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:1023",
		},
		{
			name:   "secondary inbound privileged port",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890},{"protocol":"http","listen":"127.0.0.1","port":80}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:10890",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := linuxProbeConfig(tc.config, tc.proxy); err == nil {
				t.Fatalf("%s: privileged port accepted", tc.name)
			}
		})
	}
}

func TestLinuxProbeConfigInjectsPrivateEphemeralCredentials(t *testing.T) {
	type parsedConfig struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
			Settings struct {
				Auth     string `json:"auth"`
				Accounts []struct {
					User string `json:"user"`
					Pass string `json:"pass"`
				} `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	for _, tc := range []struct {
		name     string
		config   string
		proxy    string
		protocol string
		scheme   string
	}{
		{
			name:     "noauth socks5",
			config:   `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "socks5://127.0.0.1:10890",
			protocol: "socks",
			scheme:   "socks5",
		},
		{
			name:     "caller-authenticated socks5",
			config:   `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890,"settings":{"auth":"password","accounts":[{"user":"caller","pass":"secret"}]}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "socks5://caller:secret@127.0.0.1:10890",
			protocol: "socks",
			scheme:   "socks5",
		},
		{
			name:     "noauth http",
			config:   `{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":18091}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "http://127.0.0.1:18091",
			protocol: "http",
			scheme:   "http",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			firstConfig, firstProxy, err := linuxProbeConfig(tc.config, tc.proxy)
			if err != nil {
				t.Fatalf("first call failed: %v", err)
			}
			secondConfig, secondProxy, err := linuxProbeConfig(tc.config, tc.proxy)
			if err != nil {
				t.Fatalf("second call failed: %v", err)
			}
			if firstProxy == secondProxy || firstConfig == secondConfig {
				t.Fatal("probe credentials were not randomized per request")
			}
			var decoded parsedConfig
			if err := json.Unmarshal([]byte(firstConfig), &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Inbounds) != 1 {
				t.Fatalf("expected 1 inbound, got %d", len(decoded.Inbounds))
			}
			inbound := decoded.Inbounds[0]
			if inbound.Protocol != tc.protocol || inbound.Listen != "127.0.0.1" {
				t.Fatalf("unexpected inbound: %+v", inbound)
			}
			if tc.protocol == "socks" && inbound.Settings.Auth != "password" {
				t.Fatalf("socks inbound auth = %q, want password", inbound.Settings.Auth)
			}
			if len(inbound.Settings.Accounts) != 1 {
				t.Fatalf("expected 1 account, got %+v", inbound.Settings.Accounts)
			}
			account := inbound.Settings.Accounts[0]
			if len(account.User) < 32 || len(account.Pass) < 32 || account.User == "caller" || account.Pass == "secret" {
				t.Fatalf("credentials were not replaced with ephemeral secrets: %+v", account)
			}
			u, err := url.Parse(firstProxy)
			if err != nil || u.Scheme != tc.scheme || u.User == nil {
				t.Fatalf("rewritten proxy invalid: %q (%v)", firstProxy, err)
			}
			gotPass, hasPass := u.User.Password()
			if u.User.Username() != account.User || !hasPass || gotPass != account.Pass {
				t.Fatalf("rewritten proxy credentials do not match inbound account")
			}
		})
	}
}

func TestLinuxProbeConfigRejectsMismatchedProxyAndDirectPrimaryOutbounds(t *testing.T) {
	validSocks := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`
	for name, proxy := range map[string]string{
		"empty proxy":         "",
		"wrong port":          "socks5://127.0.0.1:10891",
		"wrong scheme":        "http://127.0.0.1:10890",
		"non-loopback host":   "socks5://192.0.2.1:10890",
		"extra path":          "socks5://127.0.0.1:10890/path",
		"unsupported scheme":  "https://127.0.0.1:10890",
		"privileged port url": "socks5://127.0.0.1:80",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := linuxProbeConfig(validSocks, proxy); err == nil {
				t.Fatalf("%s: mismatched proxy %q accepted", name, proxy)
			}
		})
	}
	for _, protocol := range []string{"freedom", "blackhole", "dns", "loopback"} {
		t.Run("primary "+protocol, func(t *testing.T) {
			raw := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"direct","protocol":"` + protocol + `"}]}`
			if _, _, err := linuxProbeConfig(raw, "socks5://127.0.0.1:10890"); err == nil {
				t.Fatalf("primary %s outbound accepted", protocol)
			}
		})
	}
}
