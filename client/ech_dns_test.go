package client

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func TestECHQueryName(t *testing.T) {
	for _, test := range []struct {
		name string
		port int
		want string
	}{
		{"WSS.Example.", 443, "wss.example."},
		{"wss.example", 8443, "_8443._https.wss.example."},
		{"127.0.0.1", 443, ""},
		{"2001:db8::1", 443, ""},
		{"", 443, ""},
	} {
		t.Run(fmt.Sprintf("%s:%d", test.name, test.port), func(t *testing.T) {
			name, err := echQueryName(test.name, test.port)
			if test.want == "" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, test.want, name)
			}
		})
	}
}

func TestLookupECHConfig(t *testing.T) {
	const name, alias, target = "wss.example.", "alias.example.", "target.example."
	var udp, tcp atomic.Int32
	addr := serveECHTestDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case name:
			reply.Answer = []dns.RR{
				echTestRR(name, 10, 1, ".", []byte{1}),
				echTestRR(name, 10, 0, alias, nil),
				&dns.CNAME{Hdr: dns.RR_Header{Name: alias, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 20}, Target: target},
			}
		case target:
			if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
				udp.Add(1)
				reply.Truncated = true
			} else {
				tcp.Add(1)
				reply.Answer = []dns.RR{
					echTestRR("unrelated.example.", 1, 1, ".", []byte{2}),
					echTestRR(target, 15, 2, ".", []byte{3}, &dns.SVCBPort{Port: 8443}),
					echTestRR(target, 15, 3, ".", []byte{4}, &dns.SVCBAlpn{Alpn: []string{"h2"}}, &dns.SVCBNoDefaultAlpn{}),
					echTestRR(target, 15, 4, ".", []byte{5}, &dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_OHTTP}}, &dns.SVCBOhttp{}),
					echTestRR(target, 15, 6, ".", []byte{6}),
					echTestRR(target, 15, 5, ".", []byte{7}, &dns.SVCBAlpn{Alpn: []string{"h3", "h2"}}),
				}
			}
		case "loop.example.":
			reply.Answer = []dns.RR{echTestRR("loop.example.", 10, 0, "loop.example.", nil)}
		case "missing.example.":
			reply.Answer = []dns.RR{echTestRR("missing.example.", 10, 1, ".", nil)}
		default:
			reply.SetRcode(q, dns.RcodeNameError)
		}
		_ = w.WriteMsg(reply)
	})

	server, err := netpkg.NewDNSUpstream(addr, nil)
	require.NoError(t, err)
	config, ttl, err := lookupECHConfig(t.Context(), name, server, 443)
	require.NoError(t, err)
	require.Equal(t, []byte{7}, config)
	require.Equal(t, 10*time.Second, ttl)
	require.EqualValues(t, 1, udp.Load())
	require.EqualValues(t, 1, tcp.Load())

	for host, want := range map[string]string{
		"loop.example.":    "DNS alias loop",
		"missing.example.": "no compatible HTTPS record",
		"unknown.example.": "no compatible HTTPS record",
	} {
		_, _, err := lookupECHConfig(t.Context(), host, server, 443)
		require.ErrorContains(t, err, want)
	}
}

func TestECHConfigCache(t *testing.T) {
	const name = "wss.example."
	var queries atomic.Int32
	var ttl atomic.Uint32
	ttl.Store(300)
	addr := serveECHTestDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{echTestRR(name, ttl.Load(), 1, ".", []byte{byte(queries.Add(1))})}
		_ = w.WriteMsg(reply)
	})
	server, err := netpkg.NewDNSUpstream(addr, nil)
	require.NoError(t, err)
	cache := &echConfigCache{}
	const dials = 10
	var wg sync.WaitGroup
	for range dials {
		wg.Go(func() {
			entry, err := cache.get(t.Context(), name, server, 443)
			if err != nil {
				t.Error(err)
			} else if len(entry.configList) != 1 || entry.configList[0] != 1 {
				t.Errorf("unexpected cached config: %v", entry.configList)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, queries.Load())

	entry, err := cache.get(t.Context(), name, server, 443)
	require.NoError(t, err)
	expired := *entry
	expired.expires = time.Now().Add(-time.Second)
	cache.replace(entry, &expired)
	cache.replace(entry, nil) // A stale rejection must leave the replacement alone.
	require.Same(t, &expired, cache.current)

	ttl.Store(0)
	for _, want := range []byte{2, 3} {
		entry, err := cache.get(t.Context(), name, server, 443)
		require.NoError(t, err)
		require.Equal(t, []byte{want}, entry.configList)
	}
}

func TestECHDialRequiresConfig(t *testing.T) {
	conn, err := dialECH(t.Context(), "", nil, nil, nil)
	require.ErrorContains(t, err, "missing ECH configuration")
	require.Nil(t, conn)
}

func serveECHTestDNS(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcp.Close() })
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	for _, server := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
		<-started
	}
	return udp.LocalAddr().String()
}

func echTestRR(name string, ttl uint32, priority uint16, target string, config []byte, params ...dns.SVCBKeyValue) *dns.HTTPS {
	if len(config) > 0 {
		params = append(params, &dns.SVCBECHConfig{ECH: config})
	}
	return &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:      dns.RR_Header{Name: name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: ttl},
		Priority: priority, Target: target, Value: params,
	}}
}
