package fragment

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestFragmentConnGuardsNegativeAndEmptyLengthRanges(t *testing.T) {
	cases := []struct {
		name string
		cfg  *Config
		data []byte
	}{
		{
			name: "empty lengths non-tls",
			cfg:  &Config{PacketsFrom: 1, PacketsTo: 2},
			data: []byte("hello world"),
		},
		{
			name: "negative lengths non-tls",
			cfg:  &Config{PacketsFrom: 1, PacketsTo: 2, LengthsMin: []int64{-5}, LengthsMax: []int64{-1}},
			data: []byte("hello world"),
		},
		{
			name: "negative lengths tls hello",
			cfg:  &Config{PacketsFrom: 0, PacketsTo: 1, LengthsMin: []int64{-10}, LengthsMax: []int64{0}},
			data: append([]byte{22, 3, 1, 0, 5}, []byte("hello")...),
		},
		{
			name: "zero-length tls record",
			cfg:  &Config{PacketsFrom: 0, PacketsTo: 1, LengthsMin: []int64{1}, LengthsMax: []int64{2}},
			data: []byte{22, 3, 1, 0, 0, 99},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()

			fc, err := NewConnClient(tc.cfg, client, false)
			if err != nil {
				t.Fatal(err)
			}
			gotCh := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(server)
				gotCh <- b
			}()
			n, err := fc.Write(tc.data)
			if err != nil || n != len(tc.data) {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(tc.data))
			}
			_ = client.Close()
			got := <-gotCh
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("received %x, want %x", got, tc.data)
			}
		})
	}
}
