package dns

import (
	"fmt"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// matchedRules tells what an index that Server.domainMatcher returns stands for. Elarni: it keeps the rules, which
// only the debug log names, as they are sent; their text took 90 bytes each.
type matchedRules struct {
	clients []uint16
	ends    []uint32 // of each rule in encoded
	encoded []byte
}

func (m *matchedRules) add(client int, rules []*geodata.DomainRule) {
	for _, rule := range rules {
		// It fails for text that is not UTF-8, which no configuration can hold.
		if encoded, err := (proto.MarshalOptions{}).MarshalAppend(m.encoded, rule); err == nil {
			m.encoded = encoded
		}
		m.clients = append(m.clients, uint16(client))
		m.ends = append(m.ends, uint32(len(m.encoded)))
	}
}

func (m *matchedRules) text(match uint32) string {
	var start uint32
	if match > 0 {
		start = m.ends[match-1]
	}
	rule := new(geodata.DomainRule)
	if err := proto.Unmarshal(m.encoded[start:m.ends[match]], rule); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%s(DNS idx:%d)", rule, m.clients[match])
}

// matchedText is the part of a log line that names the rules of matches. A line that is not logged never asks for it.
type matchedText struct {
	rules   *matchedRules
	matches []uint32
}

func (t matchedText) String() string {
	texts := make([]string, 0, len(t.matches))
	for _, match := range t.matches {
		texts = append(texts, t.rules.text(match))
	}
	return fmt.Sprint(texts)
}
