package share

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

var errNullJSON = errors.New("null in a closed JSON request")

// closedJSON reads what the apps and the Rust core write for this library: at every depth a name is one of the
// declared ones, spelled the same and given once, and no value is null. A raw value is left to who reads it.
var closedJSON = json.JoinOptions(
	json.RejectUnknownMembers(true),
	jsontext.AllowInvalidUTF8(true),
	json.WithUnmarshalers(json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, out any) error {
		if _, raw := out.(*jsontext.Value); !raw && decoder.PeekKind() == jsontext.KindNull {
			return errNullJSON
		}
		return errors.ErrUnsupported
	})),
)

// DecodeClosedJSON reads a closed request into out. What it leaves out stays zero.
func DecodeClosedJSON(raw []byte, out any) error {
	return json.Unmarshal(raw, out, closedJSON)
}

// DecodeExactJSON reads a closed request that also has every field out would be written with.
func DecodeExactJSON(raw []byte, out any) error {
	if err := DecodeClosedJSON(raw, out); err != nil {
		return err
	}
	written, err := json.Marshal(out)
	if err != nil {
		return err
	}
	sent, read := jsontext.Value(bytes.Clone(raw)), jsontext.Value(written)
	if err := errors.Join(sent.Canonicalize(), read.Canonicalize()); err != nil {
		return err
	}
	if !bytes.Equal(sent, read) {
		return errors.New("a field is missing from a closed JSON request")
	}
	return nil
}
