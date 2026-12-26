package conf

import (
	"context"
	"encoding/json"

	"github.com/xtls/xray-core/common/errors"
)

// Elarni: upstream refuses the nested "vnext" and "servers" of an outbound and ignores its "mux".
// Stored and imported profiles have both, so they are read here into the settings that replaced them.
// The checks and their errors are those of the time when the nested form was the usual one.

// legacyEndpoint is the member of "vnext" (VLESS, VMess) or "servers" (SOCKS, HTTP).
type legacyEndpoint struct {
	Address *Address          `json:"address"`
	Port    uint16            `json:"port"`
	Users   []json.RawMessage `json:"users"`
}

// legacyUser is what the users of all protocols have in common.
type legacyUser struct {
	Level uint32 `json:"level"`
	Email string `json:"email"`
}

// legacyMember decodes a nested list, which must have one member.
func legacyMember[T any](raw json.RawMessage, protocol, list string) (*T, error) {
	var members []T
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, errors.New(protocol, ` settings: invalid "`, list, `"`).Base(err)
	}
	if len(members) != 1 {
		return nil, errors.New(protocol, ` settings: "`, list, `" should have one and only one member. Multiple endpoints in "`, list, `" should use multiple `, protocol, ` outbounds and routing balancer instead`)
	}
	return &members[0], nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (c *VLessOutboundConfig) FlattenLegacy() error {
	if c.LegacyVnext == nil || c.Address.Address != nil {
		return nil
	}
	server, err := legacyMember[legacyEndpoint](c.LegacyVnext, "VLESS", "vnext")
	if err != nil {
		return err
	}
	if server.Address == nil {
		return errors.New(`VLESS vnext: "address" is not set`)
	}
	if len(server.Users) != 1 {
		return errors.New(`VLESS vnext: "users" should have one and only one member. Multiple members in "users" should use multiple VLESS outbounds and routing balancer instead`)
	}
	var user struct {
		legacyUser
		Id         string          `json:"id"`
		Flow       string          `json:"flow"`
		Encryption string          `json:"encryption"`
		Reverse    json.RawMessage `json:"reverse"`
		Testpre    uint32          `json:"testpre"`
		Testseed   []uint32        `json:"testseed"`
	}
	if err := json.Unmarshal(server.Users[0], &user); err != nil {
		return errors.New(`VLESS users: invalid user`).Base(err)
	}
	if user.Reverse != nil && string(user.Reverse) != "null" {
		return errors.New(`VLESS users: please use simplified outbound's config style to use "reverse"`)
	}
	c.Address, c.Port = *server.Address, server.Port
	c.Level, c.Email = user.Level, user.Email
	c.Id, c.Flow, c.Encryption, c.Reverse = user.Id, user.Flow, user.Encryption, nil
	c.Testpre, c.Testseed = user.Testpre, user.Testseed
	return nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (c *VMessOutboundConfig) FlattenLegacy() error {
	if c.LegacyVnext == nil || c.Address.Address != nil {
		return nil
	}
	server, err := legacyMember[legacyEndpoint](c.LegacyVnext, "VMess", "vnext")
	if err != nil {
		return err
	}
	if len(server.Users) != 1 {
		return errors.New(`VMess vnext: "users" should have one and only one member. Multiple members in "users" should use multiple VMess outbounds and routing balancer instead`)
	}
	if server.Address == nil {
		return errors.New(`VMess vnext: "address" is not set`)
	}
	var user struct {
		legacyUser
		VMessAccount
	}
	if err := json.Unmarshal(server.Users[0], &user); err != nil {
		return errors.New("invalid VMess user").Base(err)
	}
	c.Address, c.Port = *server.Address, server.Port
	c.Level, c.Email = user.Level, user.Email
	c.ID, c.Security, c.Experiments = user.ID, user.Security, user.Experiments
	return nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (c *TrojanClientConfig) FlattenLegacy() error {
	if c.LegacyServers == nil || c.Address.Address != nil {
		return nil
	}
	server, err := legacyMember[struct {
		Address  *Address `json:"address"`
		Port     uint16   `json:"port"`
		Level    byte     `json:"level"`
		Email    string   `json:"email"`
		Password string   `json:"password"`
		Flow     string   `json:"flow"`
	}](c.LegacyServers, "Trojan", "servers")
	if err != nil {
		return err
	}
	if server.Address == nil {
		return errors.New("Trojan server address is not set.")
	}
	if server.Flow != "" {
		return errors.PrintRemovedFeatureError(`Flow for Trojan`, ``)
	}
	c.Address, c.Port = *server.Address, server.Port
	c.Level, c.Email, c.Password = server.Level, server.Email, server.Password
	return nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (v *ShadowsocksClientConfig) FlattenLegacy() error {
	if v.LegacyServers == nil || v.Address.Address != nil {
		return nil
	}
	server, err := legacyMember[struct {
		Address  *Address `json:"address"`
		Port     uint16   `json:"port"`
		Level    byte     `json:"level"`
		Email    string   `json:"email"`
		Cipher   string   `json:"method"`
		Password string   `json:"password"`
	}](v.LegacyServers, "Shadowsocks", "servers")
	if err != nil {
		return err
	}
	if server.Address == nil {
		return errors.New("Shadowsocks server address is not set.")
	}
	v.Address, v.Port = *server.Address, server.Port
	v.Level, v.Email = server.Level, server.Email
	v.Cipher, v.Password = server.Cipher, server.Password
	return nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (v *SocksClientConfig) FlattenLegacy() error {
	if v.LegacyServers == nil || v.Address.Address != nil {
		return nil
	}
	server, user, account, err := legacyProxyServer[SocksAccount](v.LegacyServers, "SOCKS",
		"failed to parse Socks user", "failed to parse socks account")
	if err != nil {
		return err
	}
	v.Address, v.Port = *server.Address, server.Port
	v.Level, v.Email = user.Level, user.Email
	v.Username, v.Password = account.Username, account.Password
	v.legacyUser = len(server.Users) == 1
	return nil
}

// FlattenLegacy moves a nested server into the flat fields. The flat form wins when both are given.
func (v *HTTPClientConfig) FlattenLegacy() error {
	if v.LegacyServers == nil || v.Address.Address != nil {
		return nil
	}
	server, user, account, err := legacyProxyServer[HTTPAccount](v.LegacyServers, "HTTP",
		"failed to parse HTTP user", "failed to parse HTTP account")
	if err != nil {
		return err
	}
	v.Address, v.Port = *server.Address, server.Port
	v.Level, v.Email = user.Level, user.Email
	v.Username, v.Password = account.Username, account.Password
	v.legacyUser = len(server.Users) == 1
	return nil
}

// legacyProxyServer decodes the server of a SOCKS or HTTP outbound, whose user is optional.
func legacyProxyServer[Account any](raw json.RawMessage, protocol, userError, accountError string) (*legacyEndpoint, legacyUser, Account, error) {
	var user legacyUser
	var account Account
	server, err := legacyMember[legacyEndpoint](raw, protocol, "servers")
	if err != nil {
		return nil, user, account, err
	}
	if len(server.Users) > 1 {
		return nil, user, account, errors.New(protocol, ` servers: "users" should have one member at most. Multiple members in "users" should use multiple `, protocol, ` outbounds and routing balancer instead`)
	}
	if server.Address == nil {
		return nil, user, account, errors.New(protocol, ` servers: "address" is not set`)
	}
	if len(server.Users) == 1 {
		if err := json.Unmarshal(server.Users[0], &user); err != nil {
			return nil, user, account, errors.New(userError).Base(err)
		}
		if err := json.Unmarshal(server.Users[0], &account); err != nil {
			return nil, user, account, errors.New(accountError).Base(err)
		}
	}
	return server, user, account, nil
}

// MuxConfig is the "mux" of an outbound, which "settings.multiplex" of VLESS and VMess replaced.
type MuxConfig struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int16  `json:"concurrency"`
	XudpConcurrency int16  `json:"xudpConcurrency"`
	XudpProxyUDP443 string `json:"xudpProxyUDP443"`
}

// multiplex returns the settings with the meaning that "mux" had: a concurrency of 0 is 8 and a
// negative one no mux for TCP; an XUDP concurrency of 0 shares the mux of TCP and a negative one is
// no mux for UDP. In the new settings 0 is none for TCP and shared for UDP, and only -1 is none for UDP.
func (m *MuxConfig) multiplex() (*MultiplexConfig, error) {
	switch m.XudpProxyUDP443 {
	case "", "reject", "allow", "skip":
	default:
		return nil, errors.New(`unknown "xudpProxyUDP443": `, m.XudpProxyUDP443)
	}
	if !m.Enabled {
		return nil, nil
	}
	c := &MultiplexConfig{MaxInnerConns: m.Concurrency, XudpMaxInnerConns: m.XudpConcurrency, XudpProxyUDP443: m.XudpProxyUDP443}
	if c.MaxInnerConns == 0 {
		c.MaxInnerConns = 8
	}
	if c.XudpMaxInnerConns < 0 || (c.XudpMaxInnerConns == 0 && c.MaxInnerConns < 0) {
		c.XudpMaxInnerConns = -1
	}
	c.MaxInnerConns = max(c.MaxInnerConns, 0)
	return c, nil
}

// FlattenLegacy reads the names that "maxInnerConns" and "xudpMaxInnerConns" had at first. The new ones win.
func (c *MultiplexConfig) FlattenLegacy() {
	if c.MaxInnerConns == 0 {
		c.MaxInnerConns = c.LegacyConcurrency
	}
	if c.XudpMaxInnerConns == 0 {
		c.XudpMaxInnerConns = c.LegacyXudpConcurrency
	}
}

// applyLegacyMux gives the "mux" of the outbound to a protocol that multiplexes itself.
func (c *OutboundDetourConfig) applyLegacyMux(rawConfig any) error {
	if c.MuxSettings == nil {
		return nil
	}
	var multiplex **MultiplexConfig
	switch v := rawConfig.(type) {
	case *VLessOutboundConfig:
		multiplex = &v.Multiplex
	case *VMessOutboundConfig:
		multiplex = &v.Multiplex
	}
	if multiplex != nil && *multiplex == nil {
		var err error
		if *multiplex, err = c.MuxSettings.multiplex(); err != nil {
			return errors.New("failed to build Mux config").Base(err)
		}
		return nil
	}
	if c.MuxSettings.Enabled {
		errors.LogWarning(context.Background(), `The legacy "mux" setting is ignored. To enable Multiplex for VLESS or VMess outbounds, use "settings.multiplex". If Multiplex is disabled, Xray will use ordinary outbound connections.`)
	}
	return nil
}
