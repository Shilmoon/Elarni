//go:build darwin && cgo

package dns

/*
#include <dns_sd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// What one question to mDNSResponder got: the records of each batch, until a batch without
// kDNSServiceFlagsMoreComing, and the error it ended with, if any.
enum { elarniMaxRecords = 64, elarniMaxData = 16384 };

typedef struct {
	int batchEnded;
    int overflow;
	int32_t error;
	int count;
	uint16_t types[elarniMaxRecords];
	uint32_t ttls[elarniMaxRecords];
	uint16_t lengths[elarniMaxRecords];
	int used;
	unsigned char data[elarniMaxData];
} elarniRecords;

static void elarniQueryRecordReply(DNSServiceRef ref, DNSServiceFlags flags, uint32_t interfaceIndex,
	DNSServiceErrorType errorCode, const char *fullname, uint16_t rrtype, uint16_t rrclass, uint16_t rdlen,
	const void *rdata, uint32_t ttl, void *context) {
	elarniRecords *records = context;
	if (errorCode != kDNSServiceErr_NoError) {
		records->error = errorCode;
	} else if ((flags & kDNSServiceFlagsAdd) && rrclass == kDNSServiceClass_IN && records->count < elarniMaxRecords &&
		records->used + rdlen <= elarniMaxData) {
		records->types[records->count] = rrtype;
		records->ttls[records->count] = ttl;
		records->lengths[records->count] = rdlen;
		memcpy(records->data + records->used, rdata, rdlen);
		records->used += rdlen;
		records->count++;
    } else if ((flags & kDNSServiceFlagsAdd) && rrclass == kDNSServiceClass_IN) {
        records->overflow = 1;
    }
	if (!(flags & kDNSServiceFlagsMoreComing)) {
		records->batchEnded = 1;
	}
}

static DNSServiceErrorType elarniQueryRecord(DNSServiceRef *ref, uint32_t interfaceIndex, const char *name,
	uint16_t rrtype, elarniRecords *records) {
	return DNSServiceQueryRecord(ref, kDNSServiceFlagsReturnIntermediates, interfaceIndex, name, rrtype,
		kDNSServiceClass_IN, elarniQueryRecordReply, records);
}
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	features_dns "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Elarni: System DNS on Apple. mDNSResponder keeps the DNS servers of each network interface
// apart from the ones the tunnel sets for the whole system (scoped DNS). A question scoped to the
// physical interface goes to that network's servers, out of that interface, never to the tunnel's
// DNS. The packet tunnel provider gets no other way to reach that network's resolver.

var (
	errNoPhysicalInterface = errors.New("no physical network interface for System DNS")
	errScopedQuery         = errors.New("the scoped DNS question failed")
)

// scopedExchange answers a whole query through mDNSResponder, scoped to the interface index
// gives, for any type of question.
type scopedExchange struct {
	index func() (int, error)
}

// UseScopedSystemDNS makes mDNSResponder's resolver of the physical network what System DNS asks.
func UseScopedSystemDNS() (remove func()) {
	return features_dns.SetSystemResolver(scopedExchange{index: physicalInterfaceIndex})
}

func (e scopedExchange) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	key, id, ok := parseQuery(query)
	if !ok {
		return nil, errUnparsedQuery
	}
	// mDNSResponder takes the name as a C string: a name with a byte a host name has no room for
	// (a NUL would cut it short, to another name) is not asked.
	if key.class != dnsmessage.ClassINET || !hostName(key.name) {
		return nil, errNotAnsweredBySystem
	}
	index, err := e.index()
	if err != nil {
		return nil, err
	}
	name, err := dnsmessage.NewName(key.name)
	if err != nil {
		return nil, err
	}
	records, err := queryScoped(ctx, index, key.name, key.qtype)
	if err != nil {
		return nil, err
	}
	if records.missing {
		return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
	}
	return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
		for _, record := range records.answers {
			header := dnsmessage.ResourceHeader{Name: name, Type: key.qtype, Class: dnsmessage.ClassINET, TTL: record.ttl}
			if err := b.UnknownResource(header, dnsmessage.UnknownResource{Type: key.qtype, Data: record.data}); err != nil {
				return err
			}
		}
		return nil
	})
}

type scopedRecord struct {
	ttl  uint32
	data []byte
}

type scopedAnswer struct {
	answers []scopedRecord
	// missing: the network said the name has no records of the type (or does not exist).
	missing bool
}

// queryScoped asks mDNSResponder for the records of qType of name on interface index, until it
// answered with records of that type, said there are none, or ctx ended.
func queryScoped(ctx context.Context, index int, name string, qType dnsmessage.Type) (scopedAnswer, error) {
	records := (*C.elarniRecords)(C.calloc(1, C.sizeof_elarniRecords))
	if records == nil {
		return scopedAnswer{}, errScopedQuery
	}
	defer C.free(unsafe.Pointer(records))
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	var ref C.DNSServiceRef
	if status := C.elarniQueryRecord(&ref, C.uint32_t(index), cName, C.uint16_t(qType), records); status != C.kDNSServiceErr_NoError {
		return scopedAnswer{}, errScopedQuery
	}
	defer C.DNSServiceRefDeallocate(ref)
	fd := int(C.DNSServiceRefSockFD(ref))
	if fd < 0 {
		return scopedAnswer{}, errScopedQuery
	}
	for {
		wait := 100 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(deadline))
		}
		if err := ctx.Err(); err != nil || wait <= 0 {
			if err == nil {
				err = context.DeadlineExceeded
			}
			return scopedAnswer{}, err
		}
		ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(max(wait/time.Millisecond, 1)))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return scopedAnswer{}, err
		}
		if ready == 0 {
			continue
		}
		records.batchEnded = 0
		if status := C.DNSServiceProcessResult(ref); status != C.kDNSServiceErr_NoError {
			return scopedAnswer{}, errScopedQuery
		}
		if records.overflow != 0 {
			return scopedAnswer{}, errScopedQuery
		}
		if records.batchEnded == 0 {
			continue
		}
		answer := scopedAnswer{}
		offset := 0
		for i := 0; i < int(records.count); i++ {
			length := int(records.lengths[i])
			if offset+length > len(records.data) {
				return scopedAnswer{}, errScopedQuery
			}
			if dnsmessage.Type(records.types[i]) == qType {
				data := []byte{}
				if length > 0 {
					data = C.GoBytes(unsafe.Pointer(&records.data[offset]), C.int(length))
				}
				answer.answers = append(answer.answers, scopedRecord{ttl: uint32(records.ttls[i]), data: data})
			}
			offset += length
		}
		switch {
		case len(answer.answers) > 0:
			return answer, nil
		case records.error == C.kDNSServiceErr_NoSuchRecord || records.error == C.kDNSServiceErr_NoSuchName:
			return scopedAnswer{missing: true}, nil
		case records.error != C.kDNSServiceErr_NoError:
			return scopedAnswer{}, errScopedQuery
		}
		// Only a CNAME so far: the records of the name it points to come in a later batch.
	}
}

// hostName reports whether name, in lower case with its final dot, has only the letters, digits,
// hyphens and underscores of host names and service labels between its dots.
func hostName(name string) bool {
	if name == "" || name == "." || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// physicalInterfaceIndex is the interface of the first default route that is no tunnel's: the
// network the device is on, Wi-Fi, Ethernet or, without those, cellular.
func physicalInterfaceIndex() (int, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return 0, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return 0, err
	}
	return defaultInterface(messages, net.InterfaceByIndex)
}

func defaultInterface(messages []route.Message, byIndex func(int) (*net.Interface, error)) (int, error) {
	index, best := 0, 4
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || len(m.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		v4, v6 := defaultRoute(m.Addrs[unix.RTAX_DST], m.Addrs[unix.RTAX_NETMASK])
		if !v4 && !v6 {
			continue
		}
		iface, err := byIndex(m.Index)
		if err != nil || !physicalInterface(iface) || m.Flags&unix.RTF_GATEWAY == 0 && !cellular(iface.Name) {
			continue
		}
		rank := 0
		if v6 {
			rank = 1
		}
		// iOS can keep a cellular default route while the device is on Wi-Fi.
		if cellular(iface.Name) {
			rank += 2
		}
		if rank < best {
			index, best = iface.Index, rank
		}
	}
	if index == 0 {
		return 0, errNoPhysicalInterface
	}
	return index, nil
}

func defaultRoute(destination, mask route.Addr) (v4, v6 bool) {
	// A default route's mask is all zeros, or left out.
	switch d := destination.(type) {
	case *route.Inet4Addr:
		m, ok := mask.(*route.Inet4Addr)
		return d.IP == netip.IPv4Unspecified().As4() && (mask == nil || ok && m.IP == [4]byte{}), false
	case *route.Inet6Addr:
		m, ok := mask.(*route.Inet6Addr)
		return false, d.IP == netip.IPv6Unspecified().As16() && (mask == nil || ok && m.IP == [16]byte{})
	}
	return false, false
}

// cellular: pdp_ip<N>, a point-to-point link whose default route has no gateway.
func cellular(name string) bool {
	number, ok := strings.CutPrefix(name, "pdp_ip")
	return ok && number != "" && strings.Trim(number, "0123456789") == ""
}

// physicalInterface: up, and none of the tunnels (this one's or another VPN's), loopback, or the
// links Apple keeps for itself (AirDrop, Wi-Fi Aware).
func physicalInterface(iface *net.Interface) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 ||
		iface.Flags&net.FlagPointToPoint != 0 && !cellular(iface.Name) {
		return false
	}
	for _, prefix := range []string{"utun", "ipsec", "ppp", "gif", "stf", "awdl", "llw", "anpi", "ap", "bridge", "lo"} {
		if strings.HasPrefix(iface.Name, prefix) {
			return false
		}
	}
	return true
}
