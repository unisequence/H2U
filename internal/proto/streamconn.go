package proto

import (
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// SmuxConfig returns high-throughput smux v2 settings suitable for both KCP-over-UDP and HTTP/2 streams.
func SmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 8 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	return cfg
}

// TuneKCP configures a kcp.UDPSession for high throughput and low latency over H2U HopConn.
// wnd controls send/recv window in packets (0 defaults to 1024).
func TuneKCP(sess *kcp.UDPSession, wnd int) {
	if wnd <= 0 {
		wnd = 1024
	}
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	// Fast mode with nc=1 (kcp-go's nc=0 Reno CC collapses cwnd to 1-2 packets on >50ms RTT links).
	// Immediate ACKs avoid delayed-ACK spurious fast-resends on lossy/jittery UDP paths.
	sess.SetNoDelay(1, 10, 2, 1)
	sess.SetWindowSize(wnd, wnd)
	// Account for 12-byte RTP header + 1-byte frame type + 16-byte Poly1305 tag = 29 bytes overhead.
	sess.SetMtu(DefaultMTU - 29)
	sess.SetACKNoDelay(true)
}

// H2StreamConn adapts a full-duplex HTTP/2 request/response body pair into a net.Conn for smux.
type H2StreamConn struct {
	r       io.ReadCloser
	w       io.Writer
	flusher http.Flusher
	closer  func() error
	wmu     sync.Mutex
	closed  bool
}

// NewH2StreamConn wraps reader r and writer w (with optional http.Flusher) as a net.Conn.
func NewH2StreamConn(r io.ReadCloser, w io.Writer, flusher http.Flusher, closer func() error) *H2StreamConn {
	return &H2StreamConn{
		r:       r,
		w:       w,
		flusher: flusher,
		closer:  closer,
	}
}

func (c *H2StreamConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *H2StreamConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	n, err := c.w.Write(p)
	if err == nil && c.flusher != nil {
		c.flusher.Flush()
	}
	return n, err
}

func (c *H2StreamConn) Close() error {
	c.wmu.Lock()
	if c.closed {
		c.wmu.Unlock()
		return nil
	}
	c.closed = true
	c.wmu.Unlock()

	var err1, err2 error
	if c.r != nil {
		err1 = c.r.Close()
	}
	if c.closer != nil {
		err2 = c.closer()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (c *H2StreamConn) LocalAddr() net.Addr                { return h2Addr("h2-local") }
func (c *H2StreamConn) RemoteAddr() net.Addr               { return h2Addr("h2-remote") }
func (c *H2StreamConn) SetDeadline(t time.Time) error      { return nil }
func (c *H2StreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *H2StreamConn) SetWriteDeadline(t time.Time) error { return nil }

type h2Addr string

func (a h2Addr) Network() string { return "h2" }
func (a h2Addr) String() string  { return string(a) }
