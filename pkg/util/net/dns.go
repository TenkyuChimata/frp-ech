// Copyright 2023 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const dnsTimeout = 2 * time.Second

type dnsEndpoint struct {
	protocol   string
	addr       string
	serverName string
	url        *url.URL
}

func parseDNSEndpoint(value string) (dnsEndpoint, error) {
	endpoint := dnsEndpoint{protocol: "UDP/TCP"}
	hostport, port := value, "53"
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(value, "#") {
			return dnsEndpoint{}, errors.New("invalid DNS server URL")
		}
		switch u.Scheme {
		case "tls":
			if u.Path != "" || u.RawQuery != "" || u.ForceQuery {
				return dnsEndpoint{}, errors.New("DoT URL must contain only a host and optional port")
			}
			endpoint.protocol, port = "DoT", "853"
		case "https":
			endpoint.protocol, port = "DoH", "443"
			if u.Path == "" {
				u.Path = "/dns-query"
			}
			endpoint.url = u
		default:
			return dnsEndpoint{}, fmt.Errorf("unsupported DNS scheme %q", u.Scheme)
		}
		hostport = u.Host
		if strings.Count(hostport, ":") > 1 && !strings.HasPrefix(hostport, "[") {
			return dnsEndpoint{}, errors.New("IPv6 addresses in DNS URLs must be bracketed")
		}
	}

	host, explicitPort, err := net.SplitHostPort(hostport)
	if err == nil {
		if endpoint.protocol != "UDP/TCP" {
			n, err := strconv.ParseUint(explicitPort, 10, 16)
			if err != nil || n == 0 {
				return dnsEndpoint{}, errors.New("invalid DNS server port")
			}
		} else if explicitPort == "" {
			return dnsEndpoint{}, errors.New("empty DNS server port")
		}
		port = explicitPort
	} else {
		host = hostport
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	name := strings.TrimSuffix(host, ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		name = ip.WithZone("").String()
	} else {
		_, valid := dns.IsDomainName(host)
		if name == "" || !valid || strings.HasPrefix(hostport, "[") || strings.ContainsAny(host, "[]:/\\%@ \t\r\n") {
			return dnsEndpoint{}, errors.New("invalid DNS server host")
		}
	}
	endpoint.serverName = name
	endpoint.addr = net.JoinHostPort(host, port)
	return endpoint, nil
}

// ValidateDNSServer checks the syntax without making a network request.
func ValidateDNSServer(value string) error {
	if value == "" {
		return nil
	}
	_, err := parseDNSEndpoint(value)
	return err
}

// DNSUpstream serves both Go's hostname resolver and explicit DNS record lookups.
type DNSUpstream struct {
	endpoint dnsEndpoint
	dialer   net.Dialer
	dot      *dotTransport
	doh      *http.Client
	closed   atomic.Bool
}

// NewDNSUpstream uses bootstrap only to resolve the DNS server's own hostname.
// It must be independent of the resolver that uses the returned upstream.
func NewDNSUpstream(value string, bootstrap *net.Resolver) (*DNSUpstream, error) {
	endpoint, err := parseDNSEndpoint(value)
	if err != nil {
		return nil, err
	}
	if bootstrap == nil {
		bootstrap = &net.Resolver{}
	}
	upstream := &DNSUpstream{
		endpoint: endpoint,
		dialer:   net.Dialer{Resolver: bootstrap},
	}
	tlsConfig := &tls.Config{ServerName: endpoint.serverName}
	switch endpoint.protocol {
	case "DoT":
		upstream.dot = &dotTransport{
			dialer:  tls.Dialer{NetDialer: &upstream.dialer, Config: tlsConfig},
			address: endpoint.addr,
		}
	case "DoH":
		upstream.dialer.Timeout = dnsTimeout
		upstream.doh = &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return upstream.dialer.DialContext(ctx, network, endpoint.addr)
				},
				TLSClientConfig:     tlsConfig,
				TLSHandshakeTimeout: dnsTimeout,
				ForceAttemptHTTP2:   true,
				IdleConnTimeout:     30 * time.Second,
				MaxIdleConns:        4,
				DisableCompression:  true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return upstream, nil
}

func (u *DNSUpstream) Protocol() string {
	return u.endpoint.protocol
}

func (u *DNSUpstream) Address() string {
	return u.endpoint.addr
}

// Close stops new queries and releases pooled connections. Exchanges in
// progress honor their own context and deadline.
func (u *DNSUpstream) Close() {
	u.closed.Store(true)
	if u.dot != nil {
		u.dot.close()
	}
	if u.doh != nil {
		u.doh.CloseIdleConnections()
	}
}

// Dial is the dial hook for a Go net.Resolver. With encrypted DNS, the local
// pipe carries DNS-over-TCP frames between Go's resolver and Exchange.
func (u *DNSUpstream) Dial(ctx context.Context, network, _ string) (net.Conn, error) {
	if u.closed.Load() {
		return nil, net.ErrClosed
	}
	if u.Protocol() == "UDP/TCP" {
		return u.dialer.DialContext(ctx, network, u.endpoint.addr)
	}
	ctx, cancel := context.WithCancel(ctx)
	client, server := net.Pipe()
	conn := &dnsResolverConn{Conn: client, result: make(chan error, 1), cancel: cancel}
	go func() {
		defer cancel()
		defer server.Close()
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()

		wire := &dns.Conn{Conn: server}
		query, err := wire.ReadMsg()
		if err == nil {
			var response *dns.Msg
			response, err = u.Exchange(ctx, query)
			if err == nil {
				err = wire.WriteMsg(response)
			}
		}
		conn.result <- err
	}()
	return conn, nil
}

type dnsResolverConn struct {
	net.Conn
	result chan error
	cancel context.CancelFunc
}

func (c *dnsResolverConn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

func (c *dnsResolverConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		select {
		case upstreamErr := <-c.result:
			if upstreamErr != nil {
				err = upstreamErr
			}
		default:
		}
	}
	return n, err
}

// Exchange issues a single-question DNS query using the configured transport.
func (u *DNSUpstream) Exchange(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	if u.closed.Load() {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()

	var response *dns.Msg
	var err error
	switch {
	case u.dot != nil:
		response, err = u.dot.exchange(ctx, query)
	case u.doh != nil:
		response, err = u.exchangeHTTPS(ctx, query)
	default:
		response, err = u.exchangePlain(ctx, query, "udp")
		if err == nil && response.Truncated {
			response, err = u.exchangePlain(ctx, query, "tcp")
		}
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		err = validateDNSResponse(query, response)
	}
	if err != nil {
		return nil, fmt.Errorf("%s DNS via %s: %w", u.Protocol(), u.Address(), err)
	}
	return response, nil
}

func (u *DNSUpstream) exchangePlain(ctx context.Context, query *dns.Msg, network string) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Dialer: &u.dialer}
	conn, err := client.DialContext(ctx, u.endpoint.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	response, _, err := client.ExchangeWithConnContext(ctx, query, conn)
	return response, err
}

func validateDNSResponse(query, response *dns.Msg) error {
	if response.Id != query.Id || !response.Response || response.Truncated || response.Opcode != query.Opcode ||
		len(query.Question) != 1 || len(response.Question) != 1 {
		return errors.New("invalid DNS response")
	}
	got, want := response.Question[0], query.Question[0]
	if got.Qtype != want.Qtype || got.Qclass != want.Qclass || !strings.EqualFold(got.Name, want.Name) {
		return errors.New("DNS response question does not match the query")
	}
	return nil
}
