package dns

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/features"
)

// IPOption is an object for IP query options.
type IPOption struct {
	IPv4Enable bool
	IPv6Enable bool
	FakeEnable bool
}

// Client is a Xray feature for querying DNS information.
//
// xray:api:stable
type Client interface {
	features.Feature

	// LookupIP returns IP address for the given domain. IPs may contain IPv4 and/or IPv6 addresses.
	LookupIP(domain string, option IPOption) ([]net.IP, uint32, error)
}

// HostsLookup is a Client that can answer from its static hosts alone.
type HostsLookup interface {
	// LookupHosts returns the IPs the static hosts record for domain, or nil without asking a name server.
	LookupHosts(domain string) []net.IP
}

// AnswerLookup is implemented by a Client that remembers what it answered (Elarni).
type AnswerLookup interface {
	// Answered reports whether the client gave ip as an address of domain within that answer's
	// lifetime, and at least within the last hour.
	Answered(domain string, ip net.IP) bool
	// PinsHost reports whether the static hosts record domain at all: an address, another name or a refusal.
	PinsHost(domain string) bool
}

// ServerLookup is implemented by a Client whose domain rules name servers for some domains (Elarni).
type ServerLookup interface {
	// ServerFor returns the plain DNS endpoint (an IP address and a port) of the first server that the
	// client's domain rules name for domain and that has one. ok is false when no rule names such a
	// server. A Network of net.Network_Unknown means the query's own.
	ServerFor(domain string) (server net.Destination, ok bool)
}

// ClientType returns the type of Client interface. Can be used for implementing common.HasType.
//
// xray:api:beta
func ClientType() interface{} {
	return (*Client)(nil)
}

// ErrEmptyResponse indicates that DNS query succeeded but no answer was returned.
var ErrEmptyResponse = errors.New("empty response")

const DefaultTTL = 300

type RCodeError uint16

func (e RCodeError) Error() string {
	return serial.Concat("rcode: ", uint16(e))
}

func (RCodeError) IP() net.IP {
	panic("Calling IP() on a RCodeError.")
}

func (RCodeError) Domain() string {
	panic("Calling Domain() on a RCodeError.")
}

func (RCodeError) Family() net.AddressFamily {
	panic("Calling Family() on a RCodeError.")
}

func (e RCodeError) String() string {
	return e.Error()
}

var _ net.Address = (*RCodeError)(nil)

func RCodeFromError(err error) uint16 {
	if err == nil {
		return 0
	}
	cause := errors.Cause(err)
	if r, ok := cause.(RCodeError); ok {
		return uint16(r)
	}
	return 0
}
