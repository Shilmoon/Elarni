package conf

import (
	"encoding/json"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/socks"
	"google.golang.org/protobuf/proto"
)

type SocksAccount struct {
	Username string `json:"user"`
	Password string `json:"pass"`
}

func (v *SocksAccount) Build() *socks.Account {
	return &socks.Account{
		Username: v.Username,
		Password: v.Password,
	}
}

const (
	AuthMethodNoAuth   = "noauth"
	AuthMethodUserPass = "password"
)

type SocksServerConfig struct {
	AuthMethod string          `json:"auth"`
	Users      []*SocksAccount `json:"users"`
	Accounts   []*SocksAccount `json:"accounts"`
	UDP        bool            `json:"udp"`
	Host       *Address        `json:"ip"`
	UserLevel  uint32          `json:"userLevel"`
	// UDPSocketFlows serves each UDP association as one app socket, as the TUN serves one (Elarni).
	UDPSocketFlows bool `json:"udpSocketFlows"`
}

func (v *SocksServerConfig) Build() (proto.Message, error) {
	config := new(socks.ServerConfig)
	switch v.AuthMethod {
	case AuthMethodNoAuth:
		config.AuthType = socks.AuthType_NO_AUTH
	case AuthMethodUserPass:
		config.AuthType = socks.AuthType_PASSWORD
	default:
		config.AuthType = socks.AuthType_NO_AUTH
	}

	if v.Accounts != nil {
		v.Users = v.Accounts
	}
	// TODO: PB
	if len(v.Users) > 0 {
		config.Accounts = make(map[string]string, len(v.Users))
		for _, account := range v.Users {
			config.Accounts[account.Username] = account.Password
		}
	}

	config.UdpEnabled = v.UDP
	config.UdpSocketFlows = v.UDPSocketFlows
	if v.Host != nil {
		config.Address = v.Host.Build()
	}

	config.UserLevel = v.UserLevel
	return config, nil
}

type SocksClientConfig struct {
	Address  Address `json:"address"`
	Port     uint16  `json:"port"`
	Level    uint32  `json:"level"`
	Email    string  `json:"email"`
	Username string  `json:"user"`
	Password string  `json:"pass"`

	LegacyServers json.RawMessage `json:"servers"` // Elarni: read by FlattenLegacy
	legacyUser    bool            // Elarni: a user of LegacyServers is an account also without a name
}

func (v *SocksClientConfig) Build() (proto.Message, error) {
	if err := v.FlattenLegacy(); err != nil {
		return nil, err
	}
	if v.Address.Address == nil {
		return nil, errors.New(`SOCKS settings: "address" is not set`)
	}
	config := new(socks.ClientConfig)

	server := &protocol.ServerEndpoint{
		Address: v.Address.Build(),
		Port:    uint32(v.Port),
	}
	if len(v.Username) > 0 || v.legacyUser {
		account := &SocksAccount{
			Username: v.Username,
			Password: v.Password,
		}
		user := &protocol.User{
			Level:   v.Level,
			Email:   v.Email,
			Account: serial.ToTypedMessage(account.Build()),
		}
		server.User = user
	}

	config.Server = server
	return config, nil
}
