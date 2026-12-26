package share

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// ErrUnencryptedServer is a VLESS or Trojan server without TLS, REALITY or VLESS encryption
// at a public address. Xray refuses it: everything sent to it could be read on the way. An
// import that fails for this says so, where "unsupported" sends the user to look elsewhere.
var ErrUnencryptedServer = errors.New("unencrypted_server")

func filterBuildableOutbounds(config *conf.Config) (*conf.Config, error) {
	raw, err := json.Marshal(config.OutboundConfigs)
	if err != nil {
		return nil, fmt.Errorf("failed to copy outbounds for validation: %w", err)
	}

	var validationOutbounds []conf.OutboundDetourConfig
	if err := json.Unmarshal(raw, &validationOutbounds); err != nil {
		return nil, fmt.Errorf("failed to copy outbounds for validation: %w", err)
	}
	restoreNilRawMessages(reflect.ValueOf(&validationOutbounds))

	validOutbounds := make([]conf.OutboundDetourConfig, 0, len(config.OutboundConfigs))
	var firstBuildError error
	for index := range validationOutbounds {
		// Share conversion stores the display name in sendThrough because Xray
		// has no outbound name field. It is metadata here, not a bind address.
		validationOutbounds[index].SendThrough = nil
		obRaw, err := json.Marshal(&validationOutbounds[index])
		if err == nil {
			err = validateImportClientPolicy(obRaw)
		}
		if err == nil {
			err = buildOutbound(&validationOutbounds[index])
		}
		if err != nil {
			if firstBuildError == nil {
				firstBuildError = err
			}
			continue
		}
		validOutbounds = append(validOutbounds, config.OutboundConfigs[index])
	}
	if len(validOutbounds) == 0 {
		if firstBuildError != nil {
			return nil, fmt.Errorf("no valid outbound found: %w", firstBuildError)
		}
		return nil, fmt.Errorf("no valid outbound found")
	}

	config.OutboundConfigs = validOutbounds
	return config, nil
}

var errOutboundSettings = errors.New("invalid outbound settings")

// builderPanicked sees what buildOutbound recovers; the tests fail on a runtime error there.
var builderPanicked = func(any) {}

// buildOutbound reports an outbound that Xray cannot build. A panic of a builder is an invalid
// profile, not a reason to crash the app, but only the last resort: see hasNullEntry.
func buildOutbound(outbound *conf.OutboundDetourConfig) (err error) {
	if hasNullEntry(outbound) {
		return errOutboundSettings
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = errOutboundSettings
			builderPanicked(recovered)
		}
	}()
	// Xray 26.10.29 refuses proxySettings; the profile compiler moves it to sockopt.dialerProxy.
	proxySettings := outbound.ProxySettings
	outbound.ProxySettings = nil
	defer func() { outbound.ProxySettings = proxySettings }()
	if _, err = outbound.Build(); err != nil {
		if errors.Is(err, conf.ErrUnencryptedOutbound) {
			return ErrUnencryptedServer
		}
		return err
	}
	if invalidServer(outbound) {
		return fmt.Errorf("invalid outbound server address or port")
	}
	return nil
}

// hasNullEntry reports a null in a list whose entries Xray's builder dereferences. On Windows with
// some newer processors a nil dereference ends the process before Go can recover (golang/go#81238).
func hasNullEntry(outbound *conf.OutboundDetourConfig) bool {
	if outbound.Settings == nil {
		return false
	}
	var settings struct {
		Address                                             any
		Vnext, Servers, Rules, Noises, Firewall, FinalRules []*struct{}
	}
	// A field of another type leaves an error, which is the builder's to report, and the other fields.
	_ = json.Unmarshal(*outbound.Settings, &settings)
	switch strings.ToLower(outbound.Protocol) {
	case "vless", "vmess":
		return settings.Address == nil && slices.Contains(settings.Vnext, nil) // the flat form replaces the list
	case "trojan", "shadowsocks", "socks", "http":
		return settings.Address == nil && slices.Contains(settings.Servers, nil)
	case "dns":
		return slices.Contains(settings.Rules, nil)
	case "freedom", "direct":
		return slices.Contains(settings.Noises, nil) || slices.Contains(settings.Firewall, nil) || slices.Contains(settings.FinalRules, nil)
	}
	return false
}

// Xray builds a client whose server has port 0 or a host name with a space, slash or
// colon; no share link can name it and the profile compiler refuses it.
func invalidServer(outbound *conf.OutboundDetourConfig) bool {
	servers, ok := outboundServers(outbound)
	if !ok {
		return false
	}
	for _, server := range servers {
		if server == nil || server.Port == 0 || server.Address == nil {
			return true
		}
		// The same host rule as a share link's authority.
		if address := server.Address.Address; address.Family().IsDomain() {
			host := address.Domain()
			u, err := url.Parse("x://" + host + ":1")
			if err != nil || u.Hostname() != host {
				return true
			}
			if _, err := clientPort(u); err != nil {
				return true
			}
		}
	}
	return false
}

type outboundServer struct {
	Address *conf.Address
	Port    uint16
}

// outboundServers lists the servers a proxy outbound names; ok is false for other protocols and
// for settings that do not read. An entry may be nil.
func outboundServers(outbound *conf.OutboundDetourConfig) (servers []*outboundServer, ok bool) {
	switch strings.ToLower(outbound.Protocol) {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "tuic", "shadowquic":
	default:
		return nil, false
	}
	var settings struct {
		outboundServer
		Vnext, Servers []*outboundServer
	}
	if outbound.Settings == nil || json.Unmarshal(*outbound.Settings, &settings) != nil {
		return nil, false
	}
	servers = append(settings.Vnext, settings.Servers...)
	if settings.Address != nil { // the flat form replaces the server list
		servers = []*outboundServer{&settings.outboundServer}
	}
	return servers, true
}

var rawMessageType = reflect.TypeOf(json.RawMessage{})

func restoreNilRawMessages(value reflect.Value) {
	if !value.IsValid() {
		return
	}
	if value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if !value.IsNil() {
			restoreNilRawMessages(value.Elem())
		}
		return
	}
	if value.Type() == rawMessageType {
		if value.CanSet() && bytes.Equal(bytes.TrimSpace(value.Bytes()), []byte("null")) {
			value.SetZero()
		}
		return
	}

	switch value.Kind() {
	case reflect.Struct:
		for index := range value.NumField() {
			restoreNilRawMessages(value.Field(index))
		}
	case reflect.Slice, reflect.Array:
		for index := range value.Len() {
			restoreNilRawMessages(value.Index(index))
		}
	case reflect.Map:
		iterator := value.MapRange()
		for iterator.Next() {
			item := reflect.New(iterator.Value().Type()).Elem()
			item.Set(iterator.Value())
			restoreNilRawMessages(item)
			value.SetMapIndex(iterator.Key(), item)
		}
	}
}
