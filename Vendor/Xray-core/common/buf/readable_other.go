//go:build !unix || openbsd

package buf

import "io"

const lazyReads = false

// Readable waits until a TCP connection has something to read (Elarni); not on this system.
type Readable struct{}

// NewReadable returns nil: here a read waits with its buffer.
func NewReadable(io.Reader) *Readable { return nil }

// Wait does nothing.
func (*Readable) Wait() {}
