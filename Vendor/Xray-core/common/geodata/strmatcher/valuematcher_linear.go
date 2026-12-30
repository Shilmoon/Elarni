package strmatcher

import "strings"

// LinearValueMatcher is an implementation of ValueMatcher that tries `substr` and `regex` patterns one by one.
type LinearValueMatcher struct {
	names  *MphMatcherGroup // Elarni: full and domain; a map and a tree of maps took 185 bytes a name
	substr *SubstrMatcherGroup
	regex  *SimpleMatcherGroup
}

func NewLinearValueMatcher() *LinearValueMatcher {
	return new(LinearValueMatcher)
}

// Add implements ValueMatcher.Add.
func (g *LinearValueMatcher) Add(matcher Matcher, value uint32) {
	switch matcher := matcher.(type) {
	case FullMatcher:
		g.addName(matcher.Pattern(), mphKindFull, value)
	case DomainMatcher:
		switch pattern := matcher.Pattern(); pattern {
		case "": // matches nothing
		case ".": // names that end in a dot, but not the empty one
			g.addName("", mphKindParent, value)
		default:
			g.addName(strings.TrimPrefix(pattern, "."), mphKindDomain, value)
		}
	case SubstrMatcher:
		if g.substr == nil {
			g.substr = new(SubstrMatcherGroup)
		}
		g.substr.AddSubstrMatcher(matcher, value)
	default:
		if g.regex == nil {
			g.regex = new(SimpleMatcherGroup)
		}
		g.regex.AddMatcher(matcher, value)
	}
}

func (g *LinearValueMatcher) addName(pattern string, kind uint8, value uint32) {
	if g.names == nil {
		g.names = NewMphMatcherGroup()
	}
	g.names.addExact(pattern, kind, value)
}

// Build implements ValueMatcher.Build.
func (g *LinearValueMatcher) Build() error {
	if g.names != nil {
		return g.names.Build()
	}
	return nil
}

// Match implements ValueMatcher.Match.
func (g *LinearValueMatcher) Match(input string) []uint32 {
	var result []uint32
	if g.names != nil {
		result = g.names.Match(input)
	}
	if g.substr != nil {
		result = append(result, g.substr.Match(input)...)
	}
	if g.regex != nil {
		result = append(result, g.regex.Match(input)...)
	}
	return result
}

// MatchAny implements ValueMatcher.MatchAny.
func (g *LinearValueMatcher) MatchAny(input string) bool {
	if g.names != nil && g.names.MatchAny(input) {
		return true
	}
	if g.substr != nil && g.substr.MatchAny(input) {
		return true
	}
	return g.regex != nil && g.regex.MatchAny(input)
}
