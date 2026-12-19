package net

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestDNSEndpoint(t *testing.T) {
	for _, tc := range []struct {
		value, protocol, address, name string
	}{
		{"1.1.1.1", "UDP/TCP", "1.1.1.1:53", "1.1.1.1"},
		{"127.0.0.1:1053", "UDP/TCP", "127.0.0.1:1053", "127.0.0.1"},
		{"2001:db8::1", "UDP/TCP", "[2001:db8::1]:53", "2001:db8::1"},
		{"[2001:db8::1]", "UDP/TCP", "[2001:db8::1]:53", "2001:db8::1"},
		{"resolver.example:domain", "UDP/TCP", "resolver.example:domain", "resolver.example"},
		{"tls://1.1.1.1", "DoT", "1.1.1.1:853", "1.1.1.1"},
		{"tls://one.one.one.one:853", "DoT", "one.one.one.one:853", "one.one.one.one"},
		{"tls://[fe80::1%25eth0]:8853", "DoT", "[fe80::1%eth0]:8853", "fe80::1"},
		{"https://1.1.1.1/dns-query", "DoH", "1.1.1.1:443", "1.1.1.1"},
		{"https://cloudflare-dns.com/dns-query", "DoH", "cloudflare-dns.com:443", "cloudflare-dns.com"},
		{"https://[2001:db8::1]:8443/private", "DoH", "[2001:db8::1]:8443", "2001:db8::1"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			got, err := parseDNSEndpoint(tc.value)
			require.NoError(t, err)
			require.Equal(t, tc.protocol, got.protocol)
			require.Equal(t, tc.address, got.addr)
			require.Equal(t, tc.name, got.serverName)
		})
	}
	for _, value := range []string{
		"http://127.0.0.1/dns-query", "tls://", "tls://host:", "tls://host:65536", "tls://host:0",
		"tls://host/path", "tls://host?", "https://user:pass@host", "https://host/#fragment",
		"https://[::1", "https://2001:db8::1/dns-query", "tls://[host]:853", "host:bad:port",
	} {
		t.Run(value, func(t *testing.T) { require.Error(t, ValidateDNSServer(value)) })
	}
	require.NoError(t, ValidateDNSServer(""))
}

func TestEncryptedDNS(t *testing.T) {
	for _, protocol := range []string{"DoT", "DoH"} {
		t.Run(protocol, func(t *testing.T) {
			const resolverName = "resolver.example.com"
			var bootstrapQueries atomic.Int32
			bootstrapAddr := startTestDNS(t, &dns.Server{Net: "udp", Addr: "127.0.0.1:0"}, func(q *dns.Msg) *dns.Msg {
				bootstrapQueries.Add(1)
				question := q.Question[0]
				reply := new(dns.Msg).SetReply(q)
				if question.Name != dns.Fqdn(resolverName) {
					t.Errorf("application name reached bootstrap: %s", question.Name)
				} else if question.Qtype == dns.TypeA {
					reply.Answer = []dns.RR{&dns.A{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
						A:   net.IPv4(127, 0, 0, 1),
					}}
				}
				return reply
			})
			bootstrap := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, bootstrapAddr)
				},
			}
			ipURL, roots, connections, receivedSlow := startEncryptedTestDNS(t, protocol, "127.0.0.1:0")
			endpoint, err := parseDNSEndpoint(ipURL)
			require.NoError(t, err)
			_, port, err := net.SplitHostPort(endpoint.addr)
			require.NoError(t, err)
			url := "tls://" + net.JoinHostPort(resolverName, port)
			if protocol == "DoH" {
				url = "https://" + net.JoinHostPort(resolverName, port)
			}
			upstream, err := NewDNSUpstream(url, bootstrap)
			require.NoError(t, err)
			t.Cleanup(upstream.Close)
			resolver := &net.Resolver{PreferGo: true, Dial: upstream.Dial}

			// The untrusted certificate fails both the wire and Go resolver paths.
			query := new(dns.Msg).SetQuestion("frp.example.", dns.TypeHTTPS)
			_, err = upstream.Exchange(t.Context(), query)
			require.ErrorContains(t, err, "certificate")
			_, err = resolver.LookupIP(t.Context(), "ip4", "frp.example.")
			require.ErrorContains(t, err, "certificate")

			// Use a fresh transport after the first one has been exercised.
			upstream, err = NewDNSUpstream(url, bootstrap)
			require.NoError(t, err)
			t.Cleanup(upstream.Close)
			trustTestDNS(upstream, roots)
			resolver = &net.Resolver{PreferGo: true, Dial: upstream.Dial}

			before := connections.Load()
			for range 3 {
				reply, err := upstream.Exchange(t.Context(), query)
				require.NoError(t, err)
				require.Equal(t, query.Id, reply.Id)
				require.IsType(t, &dns.HTTPS{}, reply.Answer[0])
			}
			require.Equal(t, before+1, connections.Load(), "sequential queries should reuse a connection")
			ipv4, err := resolver.LookupIP(t.Context(), "ip4", "frp.example.")
			require.NoError(t, err)
			require.Len(t, ipv4, 1)
			require.Equal(t, "192.0.2.1", ipv4[0].String())
			ipv6, err := resolver.LookupIP(t.Context(), "ip6", "frp.example.")
			require.NoError(t, err)
			require.Len(t, ipv6, 1)
			require.Equal(t, "2001:db8::1", ipv6[0].String())
			require.Positive(t, bootstrapQueries.Load())

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := upstream.Exchange(ctx, new(dns.Msg).SetQuestion("slow.example.", dns.TypeA))
				done <- err
			}()
			select {
			case <-receivedSlow:
			case <-time.After(3 * time.Second):
				t.Fatal("encrypted resolver did not receive the slow query")
			}
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					if _, err := upstream.Exchange(t.Context(), query); err != nil {
						t.Error(err)
					}
				})
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("canceled DNS exchange did not return")
			}
			wg.Wait()

			// An IP literal requires a matching IP SAN and no bootstrap lookup.
			ipUpstream, err := NewDNSUpstream(ipURL, &net.Resolver{PreferGo: true, Dial: func(
				context.Context, string, string,
			) (net.Conn, error) {
				t.Error("IP-literal upstream attempted a bootstrap lookup")
				return nil, net.ErrClosed
			}})
			require.NoError(t, err)
			t.Cleanup(ipUpstream.Close)
			trustTestDNS(ipUpstream, roots)
			_, err = ipUpstream.Exchange(t.Context(), query)
			require.NoError(t, err)
		})
	}
}

func TestEncryptedDNSIPv6Endpoint(t *testing.T) {
	for _, protocol := range []string{"DoT", "DoH"} {
		t.Run(protocol, func(t *testing.T) {
			endpoint, roots, _, _ := startEncryptedTestDNS(t, protocol, "[::1]:0")
			upstream, err := NewDNSUpstream(endpoint, nil)
			require.NoError(t, err)
			t.Cleanup(upstream.Close)
			trustTestDNS(upstream, roots)
			response, err := upstream.Exchange(t.Context(), new(dns.Msg).SetQuestion("frp.example.", dns.TypeAAAA))
			require.NoError(t, err)
			require.Equal(t, "2001:db8::1", response.Answer[0].(*dns.AAAA).AAAA.String())
		})
	}
}

func TestDoHRejectsRedirectAndMalformedResponses(t *testing.T) {
	for _, failure := range []string{"redirect", "content type", "oversize", "wrong ID", "wrong question", "truncated"} {
		t.Run(failure, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("followed an encrypted DNS redirect to plaintext HTTP")
			}))
			t.Cleanup(target.Close)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, _ := io.ReadAll(r.Body)
				query := new(dns.Msg)
				if err := query.Unpack(wire); err != nil {
					t.Error(err)
					return
				}
				reply := new(dns.Msg).SetReply(query)
				w.Header().Set("Content-Type", dohMediaType)
				switch failure {
				case "redirect":
					http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
					return
				case "content type":
					w.Header().Set("Content-Type", "text/plain")
				case "oversize":
					_, _ = w.Write(make([]byte, dns.MaxMsgSize+1))
					return
				case "wrong ID":
					reply.Id++
				case "wrong question":
					reply.Question[0].Qtype = dns.TypeTXT
				case "truncated":
					reply.Truncated = true
				}
				payload, _ := reply.Pack()
				_, _ = w.Write(payload)
			}))
			t.Cleanup(server.Close)
			upstream, err := NewDNSUpstream(server.URL, nil)
			require.NoError(t, err)
			t.Cleanup(upstream.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			trustTestDNS(upstream, roots)
			_, err = upstream.Exchange(t.Context(), new(dns.Msg).SetQuestion("frp.example.", dns.TypeA))
			require.Error(t, err)
		})
	}
}

func trustTestDNS(upstream *DNSUpstream, roots *x509.CertPool) {
	if upstream.dot != nil {
		upstream.dot.dialer.Config.RootCAs = roots
	} else {
		upstream.doh.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	}
}

func startTestDNS(t *testing.T, server *dns.Server, answer func(*dns.Msg) *dns.Msg) string {
	t.Helper()
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if response := answer(q); response != nil {
			_ = w.WriteMsg(response)
		}
	})
	go func() {
		var err error
		if server.Listener != nil {
			err = server.ActivateAndServe()
		} else {
			err = server.ListenAndServe()
		}
		if err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("DNS test listener did not start")
	}
	t.Cleanup(func() { require.NoError(t, server.Shutdown()) })
	if server.Listener != nil {
		return server.Listener.Addr().String()
	}
	return server.PacketConn.LocalAddr().String()
}

func startEncryptedTestDNS(t *testing.T, protocol, address string) (string, *x509.CertPool, *atomic.Int32, <-chan struct{}) {
	t.Helper()
	var connections atomic.Int32
	slow := make(chan struct{}, 1)
	answer := func(query *dns.Msg) *dns.Msg {
		q := query.Question[0]
		if q.Name == "slow.example." {
			slow <- struct{}{}
			return nil
		}
		reply := new(dns.Msg).SetReply(query)
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass}
		switch q.Qtype {
		case dns.TypeA:
			reply.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, 1)}}
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::1")}}
		case dns.TypeHTTPS:
			reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr, Priority: 1, Target: "."}}}
		}
		return reply
	}
	listener, err := net.Listen("tcp", address)
	if err != nil && address == "[::1]:0" {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	require.NoError(t, err)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" || r.Header.Get("Accept") != dohMediaType {
			t.Error("incorrect DoH request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if err != nil || query.Unpack(data) != nil || query.Id != 0 {
			t.Error("invalid wire query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := answer(query)
		if reply == nil {
			<-r.Context().Done()
			return
		}
		payload, _ := reply.Pack()
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(payload)
	})
	https := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: handler, ReadHeaderTimeout: time.Second},
	}
	t.Cleanup(https.Close)
	https.EnableHTTP2 = true
	https.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	https.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())

	if protocol == "DoH" {
		return https.URL, roots, &connections, slow
	}
	dotListener, err := tls.Listen("tcp", address, &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			connections.Add(1)
			return nil, nil
		},
		Certificates: https.TLS.Certificates,
	})
	require.NoError(t, err)
	dotAddr := startTestDNS(t, &dns.Server{Listener: dotListener}, answer)
	return "tls://" + dotAddr, roots, &connections, slow
}
