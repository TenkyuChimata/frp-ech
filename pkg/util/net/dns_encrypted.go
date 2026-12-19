package net

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const dohMediaType = "application/dns-message"

func (u *DNSUpstream) exchangeHTTPS(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	// RFC 8484 recommends zero as the DNS ID because HTTP matches each response
	// to its request. Restore the caller's ID after checking the wire response.
	wire := *query
	wire.Id = 0
	payload, err := wire.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.endpoint.url.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)

	resp, err := u.doh.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP status %s", resp.Status)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType != dohMediaType {
		return nil, errors.New("invalid DoH response content type")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errors.New("DoH response exceeds the maximum DNS message size")
	}
	response := new(dns.Msg)
	if err := response.Unpack(body); err != nil {
		return nil, err
	}
	if response.Id != wire.Id {
		return nil, dns.ErrId
	}
	response.Id = query.Id
	return response, nil
}

// Keep one idle DoT connection. Each in-flight query owns its connection so
// cancellation or a bad response cannot interrupt other queries.
type dotTransport struct {
	dialer  tls.Dialer
	address string

	mu     sync.Mutex
	idle   *tls.Conn
	timer  *time.Timer
	closed bool
}

func (t *dotTransport) exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	t.mu.Lock()
	conn := t.idle
	if conn != nil {
		t.idle = nil
		t.timer.Stop()
	}
	t.mu.Unlock()

	if conn != nil {
		response, err := t.roundTrip(ctx, query, conn)
		if err == nil || ctx.Err() != nil {
			return response, err
		}
		// An upstream may have closed an idle connection. Retry over fresh TLS.
	}

	fresh, err := t.dialer.DialContext(ctx, "tcp", t.address)
	if err != nil {
		return nil, err
	}
	return t.roundTrip(ctx, query, fresh.(*tls.Conn))
}

func (t *dotTransport) roundTrip(ctx context.Context, query *dns.Msg, conn *tls.Conn) (*dns.Msg, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	response, _, err := (&dns.Client{}).ExchangeWithConnContext(ctx, query, &dns.Conn{Conn: conn})
	stopped := stop()
	if err == nil {
		err = validateDNSResponse(query, response)
	}
	if err != nil || !stopped || ctx.Err() != nil {
		_ = conn.NetConn().Close()
		return response, err
	}

	t.mu.Lock()
	if t.closed || t.idle != nil {
		t.mu.Unlock()
		_ = conn.NetConn().Close()
		return response, nil
	}
	t.idle = conn
	t.timer = time.AfterFunc(30*time.Second, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.idle == conn {
			t.idle = nil
			_ = conn.NetConn().Close()
		}
	})
	t.mu.Unlock()
	return response, nil
}

func (t *dotTransport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	if t.idle != nil {
		t.timer.Stop()
		_ = t.idle.NetConn().Close()
		t.idle = nil
	}
}
