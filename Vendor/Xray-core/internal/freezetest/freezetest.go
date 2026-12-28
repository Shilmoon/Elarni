// Package freezetest stands for a network that stops passing the packets of the connections open at one moment,
// while new connections to the same server work (Elarni): a censor froze the flow, or a NAT forgot it.
package freezetest

import (
	"net"
	"sync"
	"testing"
)

// Path is the network between clients and one server. Clients connect to Addr.
type Path struct {
	addr   net.Addr
	mu     sync.Mutex
	conns  []*conn
	silent chan struct{}  // while the whole path is silent, new connections too: closed when that ends
	flows  sync.WaitGroup // see Carrier.Try
}

type conn struct {
	frozen chan struct{} // while it is frozen: closed when it thaws
}

// New opens a path to server ("tcp" or "udp") until the test ends. The client is to be made after it, and so closes
// before it.
func New(t testing.TB, network string, server net.Addr) *Path {
	t.Helper()
	p := &Path{}
	if network == "udp" {
		p.udp(t, server)
	} else {
		p.tcp(t, server)
	}
	t.Cleanup(func() { // neither what a frozen connection holds back nor a flow must outlive the test
		p.Thaw()
		p.flows.Wait()
	})
	return p
}

// Addr is where clients reach the server.
func (p *Path) Addr() net.Addr { return p.addr }

// Freeze stops the connections open now.
func (p *Path) Freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		if c.frozen == nil {
			c.frozen = make(chan struct{})
		}
	}
}

// Silence stops the connections open now and those to come.
func (p *Path) Silence() {
	p.Freeze()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.silent == nil {
		p.silent = make(chan struct{})
	}
}

// Thaw lets everything pass again. A TCP connection delivers what it held back, as retransmission would.
func (p *Path) Thaw() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		if c.frozen != nil {
			close(c.frozen)
			c.frozen = nil
		}
	}
	if p.silent != nil {
		close(p.silent)
		p.silent = nil
	}
}

// Connections is how many connections clients have opened so far.
func (p *Path) Connections() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

func (p *Path) open() *conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := &conn{}
	if p.silent != nil {
		c.frozen = make(chan struct{})
	}
	p.conns = append(p.conns, c)
	return c
}

// held is nil while c passes packets, else closed once it does again.
func (p *Path) held(c *conn) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return c.frozen
}

func (p *Path) tcp(t testing.TB, server net.Addr) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	p.addr = listener.Addr()
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			c := p.open()
			go func() {
				if held := p.held(c); held != nil {
					<-held
				}
				upstream, err := net.Dial("tcp", server.String())
				if err != nil {
					client.Close()
					return
				}
				pipe := func(to, from net.Conn) {
					defer to.Close()
					data := make([]byte, 32<<10)
					for {
						n, err := from.Read(data)
						if held := p.held(c); held != nil {
							<-held
						}
						if err != nil {
							return
						}
						if _, err := to.Write(data[:n]); err != nil {
							return
						}
					}
				}
				go pipe(client, upstream)
				pipe(upstream, client)
			}()
		}
	}()
}

func (p *Path) udp(t testing.TB, server net.Addr) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	p.addr = socket.LocalAddr()
	type client struct {
		*conn
		upstream net.PacketConn
	}
	go func() {
		clients := map[string]client{}
		defer func() {
			for _, c := range clients {
				c.upstream.Close()
			}
		}()
		packet := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			c, known := clients[from.String()]
			if !known {
				upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					return
				}
				c = client{p.open(), upstream}
				clients[from.String()] = c
				go func() {
					packet := make([]byte, 65535)
					for {
						n, _, err := upstream.ReadFrom(packet)
						if err != nil {
							return
						}
						if p.held(c.conn) == nil {
							socket.WriteTo(packet[:n], from)
						}
					}
				}()
			}
			if p.held(c.conn) == nil {
				c.upstream.WriteTo(packet[:n], server)
			}
		}
	}()
}
