package share

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const (
	linkMaskSalamander = `{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`
	linkMaskOther      = `{"udp":[{"type":"salamander","settings":{"password":"other"}}]}`
)

// linkMaskPasswords are the mask passwords of each imported profile, in order.
func linkMaskPasswords(t *testing.T, imported *ClientImport) []string {
	t.Helper()
	var passwords []string
	for _, profile := range imported.Profiles {
		var config struct {
			Outbounds []struct {
				StreamSettings struct {
					Finalmask struct {
						UDP []struct {
							Type     string
							Settings struct{ Password string }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(profile.Config, &config); err != nil {
			t.Fatal(err)
		}
		for _, mask := range config.Outbounds[0].StreamSettings.Finalmask.UDP {
			passwords = append(passwords, mask.Type+":"+mask.Settings.Password)
		}
	}
	return passwords
}

// A link's "fm" is kept as sent or the link is refused: no reader takes the first of two, drops
// one it cannot unescape, or imports the server without the mask the link names.
func TestLinkFinalMaskIsKeptOrRefused(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	one := "&fm=" + url.QueryEscape(linkMaskSalamander)
	carriers := map[string]string{
		"vless":     "vless://00000000-0000-4000-8000-000000000001@203.0.113.9:443?encryption=none&security=tls&sni=v.example.com&type=kcp",
		"trojan":    "trojan://fixture@203.0.113.9:443?security=tls&sni=v.example.com&type=kcp",
		"vmess":     "vmess://00000000-0000-4000-8000-000000000001@203.0.113.9:443?security=tls&sni=v.example.com&type=kcp",
		"ss":        "ss://YWVzLTI1Ni1nY206Zml4dHVyZQ@203.0.113.9:443?type=kcp",
		"hysteria2": "hy2://fixture@203.0.113.9:443?sni=v.example.com",
		"hop list":  "hy2://fixture@203.0.113.9:443,20000-20009?sni=v.example.com",
		"wireguard": "wireguard://" + url.PathEscape(key) + "@203.0.113.9:51820?address=10.20.0.2/32&publickey=" + url.QueryEscape(key),
	}
	for carrier, base := range carriers {
		imported, err := ImportClientProfiles(base + one)
		if err != nil || len(imported.Profiles) != 1 {
			t.Fatalf("%s: one valid fm was not imported: %v", carrier, err)
		}
		if carrier != "wireguard" {
			// A hop list adds its own mask after the link's.
			if got := linkMaskPasswords(t, imported); len(got) == 0 || got[0] != "salamander:secret" || len(got) > 2 {
				t.Errorf("%s: imported masks %v", carrier, got)
			}
		}
		for name, query := range map[string]string{
			"the same fm twice":   one + one,
			"two fm values":       "&fm=" + url.QueryEscape(linkMaskOther) + one,
			"an escaped key":      one + "&%66m=" + url.QueryEscape(linkMaskOther),
			"a malformed escape":  "&fm=%ZZ",
			"a malformed tail":    "&fm=" + url.QueryEscape(linkMaskSalamander) + "%Z",
			"an array":            "&fm=" + url.QueryEscape(`[]`),
			"a repeated key":      "&fm=" + url.QueryEscape(`{"udp":[],"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`),
			"a case-folded key":   "&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}],"UDP":[]}`),
			"a repeated password": "&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"secret","password":"other"}}]}`),
			"text after the mask": "&fm=" + url.QueryEscape(linkMaskSalamander+`{}`),
			"an invalid byte":     "&fm=" + strings.Replace(url.QueryEscape(linkMaskSalamander), "secret", "%FF", 1),
			"a space":             "&fm=+",
			"an escaped space":    "&fm=%20",
			"a line break":        "&fm=%0A",
		} {
			if imported, err := ImportClientProfiles(base + query); err == nil {
				t.Errorf("%s with %s: imported with masks %v", carrier, name, linkMaskPasswords(t, imported))
			}
		}
	}
	// A hop list adds its mask to the link's, under whichever case the link spells "udp" in.
	spelled := "&fm=" + url.QueryEscape(strings.Replace(linkMaskSalamander, `"udp"`, `"UDP"`, 1))
	if imported, err := ImportClientProfiles(carriers["hop list"] + spelled); err != nil || !slices.Equal(linkMaskPasswords(t, imported), []string{"salamander:secret", "udphop:"}) {
		t.Errorf("a hop list with a mask under UDP: imported %v, %v", imported, err)
	}
	// An empty or null "fm" is a link without a mask, as generators write it for such servers. A
	// WireGuard link refused it before and still does.
	for carrier, base := range carriers {
		for name, query := range map[string]string{"an empty fm": "&fm=", "fm without a value": "&fm", "a null fm": "&fm=null", "a padded null fm": "&fm=%20null%0A"} {
			imported, err := ImportClientProfiles(base + query)
			if carrier == "wireguard" {
				if err == nil {
					t.Errorf("%s with %s: imported", carrier, name)
				}
				continue
			}
			if err != nil || len(imported.Profiles) != 1 {
				t.Errorf("%s with %s: not imported: %v", carrier, name, err)
				continue
			}
			for _, mask := range linkMaskPasswords(t, imported) {
				if strings.HasPrefix(mask, "salamander:") {
					t.Errorf("%s with %s: imported with mask %s", carrier, name, mask)
				}
			}
		}
	}
	// A WireGuard link's keys are read in any case, its mask's too: one of them, however spelled.
	for _, name := range []string{"FM", "fM", "Fm", "%66M"} {
		imported, err := ImportClientProfiles(carriers["wireguard"] + "&" + name + "=" + url.QueryEscape(linkMaskSalamander))
		if err != nil || len(imported.Profiles) != 1 || !strings.Contains(string(imported.Profiles[0].Config), `"salamander"`) {
			t.Errorf("a WireGuard link with %s: %v", name, err)
		}
		for problem, query := range map[string]string{
			"beside fm":     one + "&" + name + "=" + url.QueryEscape(linkMaskSalamander),
			"before fm":     "&" + name + "=" + url.QueryEscape(linkMaskSalamander) + one,
			"beside Fm":     "&Fm=" + url.QueryEscape(linkMaskOther) + "&" + name + "=" + url.QueryEscape(linkMaskSalamander),
			"empty":         "&" + name + "=",
			"null":          "&" + name + "=null",
			"an array":      "&" + name + "=" + url.QueryEscape(`[]`),
			"a folded key":  "&" + name + "=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}],"UDP":[]}`),
			"asks for XDNS": "&" + name + "=" + url.QueryEscape(`{"udp":[{"type":"xdns","settings":{"domain":"t.example.com"}}]}`),
		} {
			if name == "Fm" && problem == "beside Fm" {
				continue
			}
			if _, err := ImportClientProfiles(carriers["wireguard"] + query); err == nil {
				t.Errorf("a WireGuard link with %s %s was imported", name, problem)
			}
		}
	}
}

// "fm" is decoded as a form value: generators that write a space as "+" keep working.
func TestLinkFinalMaskKeepsFormDecoding(t *testing.T) {
	base := "vless://00000000-0000-4000-8000-000000000001@203.0.113.9:443?encryption=none&security=tls&sni=v.example.com&type=kcp&fm="
	for link, want := range map[string]string{
		base + `%7B%22udp%22%3A+%5B%7B%22type%22%3A+%22salamander%22%2C+%22settings%22%3A+%7B%22password%22%3A+%22a+b%22%7D%7D%5D%7D`: "salamander:a b",
		base + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"a+b"}}]}`):                                       "salamander:a+b",
	} {
		imported, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatal(err)
		}
		if got := linkMaskPasswords(t, imported); len(got) != 1 || got[0] != want {
			t.Errorf("imported masks %v, want %s", got, want)
		}
	}
}

// A legacy VMess link has no FinalMask field: one that is not XDNS is left unread, as before.
func TestLegacyVMessLinkLeavesAnotherMaskUnread(t *testing.T) {
	qr := `{"add":"203.0.113.9","port":443,"id":"00000000-0000-4000-8000-000000000001","net":"kcp","fm":` + linkMaskSalamander + `}`
	imported, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString([]byte(qr)))
	if err != nil || len(imported.Profiles) != 1 || len(linkMaskPasswords(t, imported)) != 0 {
		t.Fatalf("imported %v, %v", imported, err)
	}
}

// A Shadowsocks plugin link takes the plugin's stream, which holds no FinalMask: an "fm" it cannot
// keep refuses the link, as a malformed one does on every other reader.
func TestShadowsocksPluginLinkKeepsNoFinalMask(t *testing.T) {
	for _, plugin := range []string{"obfs-local;obfs=http;obfs-host=example.com", "v2ray-plugin;mode=websocket;host=cdn.example;path=/ws"} {
		base := "ss://YWVzLTI1Ni1nY206Zml4dHVyZQ@203.0.113.9:8388/?plugin=" + url.QueryEscape(plugin)
		for name, query := range map[string]string{"no fm": "", "an empty fm": "&fm=", "a null fm": "&fm=null", "an empty mask": "&fm=" + url.QueryEscape(`{}`)} {
			if imported, err := ImportClientProfiles(base + query); err != nil || len(imported.Profiles) != 1 {
				t.Errorf("%s with %s: not imported: %v", plugin, name, err)
			}
		}
		for name, query := range map[string]string{
			"a UDP mask":         "&fm=" + url.QueryEscape(linkMaskSalamander),
			"a TCP mask":         "&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment"}]}`),
			"a TCP mask as TCP":  "&fm=" + url.QueryEscape(`{"TCP":[{"type":"fragment"}]}`),
			"QUIC parameters":    "&fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr"}}`),
			"a malformed escape": "&fm=%ZZ",
			"an array":           "&fm=" + url.QueryEscape(`[]`),
			"the same fm twice":  "&fm=" + url.QueryEscape(`{}`) + "&fm=" + url.QueryEscape(`{}`),
			"an escaped key":     "&fm=" + url.QueryEscape(`{}`) + "&%66m=" + url.QueryEscape(linkMaskSalamander),
			"a repeated key":     "&fm=" + url.QueryEscape(`{"tcp":[],"tcp":[]}`),
			"a space":            "&fm=+",
		} {
			if imported, err := ImportClientProfiles(base + query); err == nil {
				t.Errorf("%s with %s: imported as %s", plugin, name, imported.Profiles[0].Config)
			}
		}
	}
}
