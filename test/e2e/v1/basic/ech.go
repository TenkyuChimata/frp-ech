package basic

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	"golang.org/x/crypto/cryptobyte"

	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/pkg/cert"
)

const (
	echPublicName = "public.example.test"
	echOriginName = "wss.example.test"
	wssTLSLog     = "WSS TLS handshake completed"
)

type echConnKey struct{}

type echUpgrade struct {
	conn net.Conn
	tls  tls.ConnectionState
	host string
	path string
}

var _ = ginkgo.Describe("[Feature: Client-Server] WSS with ECH", func() {
	f := framework.NewDefaultFramework()

	ginkgo.DescribeTable("negotiates TLS 1.3 and ECH through a TLS-terminating reverse proxy",
		func(mux, useProxy bool, dnsTransport string) {
			serverConf := consts.DefaultServerConfig + fmt.Sprintf("\ntransport.tcpMux = %t\n", mux)
			f.RunProcesses(serverConf, nil)
			frps := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", f.PortByName(consts.PortServerName))}

			_, oldList := testECHKey(1, false)
			key, newList := testECHKey(2, mux)
			tlsConfig, caPath := testECHTLSConfig(f.TempDirectory)
			tlsConfig.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{key}
			if mux {
				tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			}
			edge, upgrades := testECHEdge(tlsConfig, httputil.NewSingleHostReverseProxy(frps))
			port := edge.Listener.Addr().(*net.TCPAddr).Port
			dnsAddr, queries, addressQueries := testECHDNS(f, dnsTransport, port, echOriginName, func(n int32) []byte {
				if mux || n == 1 {
					return oldList
				}
				return newList
			})

			remotePort := f.AllocPort()
			addr := echOriginName
			if useProxy {
				addr = "127.0.0.1"
			}
			conf := testECHClientConfig(port, addr, echOriginName, dnsAddr, caPath) +
				fmt.Sprintf("\ntransport.tcpMux = %t\ntransport.poolCount = 2\n", mux)
			var adminPort, metricsPort int
			if !useProxy {
				adminPort, metricsPort = f.AllocPort(), f.AllocPort()
				conf += fmt.Sprintf("webServer.addr = %q\nwebServer.port = %d\n", echOriginName, adminPort)
				conf += fmt.Sprintf("metricsServer.addr = %q\nmetricsServer.port = %d\n", echOriginName, metricsPort)
			}
			var connects *atomic.Int32
			if useProxy {
				var proxyURL string
				proxyURL, connects = testECHConnectProxy(edge.Listener.Addr().String())
				conf += fmt.Sprintf("transport.proxyURL = %q\n", proxyURL)
			}
			conf += fmt.Sprintf(`
[[proxies]]
name = "ech-test"
type = "tcp"
localIP = "127.0.0.1"
localPort = {{ .%s }}
remotePort = %d
`, framework.TCPEchoServerPort, remotePort)
			rendered, _, err := f.RenderTemplates([]string{conf})
			framework.ExpectNoError(err)
			frpc, _, err := f.StartFrpc("-c", f.GenerateConfigFile(rendered[0]))
			framework.ExpectNoError(err)
			framework.ExpectNoError(frpc.WaitForOutput("[ech-test] start proxy success", 1, 10*time.Second), frpc.Output())
			framework.NewRequestExpect(f).Port(remotePort).Ensure()
			gomega.Expect(frpc.Output()).To(gomega.ContainSubstring("DNS transport=" + dnsTransport))
			if !useProxy {
				gomega.Expect(addressQueries.Load()).To(gomega.BeNumerically(">=", 6))
				for _, port := range []int{adminPort, metricsPort} {
					framework.ExpectNoError(framework.WaitForTCPReady(fmt.Sprintf("127.0.0.1:%d", port), time.Second))
				}
			}

			var upgrade echUpgrade
			gomega.Eventually(upgrades).Should(gomega.Receive(&upgrade))
			gomega.Expect(upgrade.tls.ECHAccepted).To(gomega.BeTrue())
			gomega.Expect(upgrade.tls.Version).To(gomega.Equal(uint16(tls.VersionTLS13)))
			gomega.Expect(upgrade.tls.NegotiatedProtocol).To(gomega.Equal("http/1.1"))
			gomega.Expect(upgrade.tls.ServerName).To(gomega.Equal(echOriginName))
			gomega.Expect(upgrade.host).To(gomega.Equal(echOriginName))
			gomega.Expect(upgrade.path).To(gomega.Equal(netpkg.FrpWebsocketPath))
			expectWSSTLSLog(frpc.Output(), upgrade.tls, true)
			gomega.Expect(frpc.CountOutput(wssTLSLog)).To(gomega.Equal(1))
			if mux {
				gomega.Expect(upgrade.tls.CurveID).To(gomega.Equal(tls.X25519MLKEM768))
				// Break the physical connection and verify the new connector
				// uses the authenticated retry config cached by the service.
				framework.ExpectNoError(upgrade.conn.Close())
				framework.ExpectNoError(frpc.WaitForOutput("[ech-test] start proxy success", 2, 15*time.Second), frpc.Output())
				gomega.Eventually(upgrades).Should(gomega.Receive(&upgrade))
				gomega.Expect(upgrade.tls.ECHAccepted).To(gomega.BeTrue())
				framework.NewRequestExpect(f).Port(remotePort).Ensure()
				gomega.Expect(queries.Load()).To(gomega.Equal(int32(1)))
				gomega.Expect(frpc.CountOutput(wssTLSLog)).To(gomega.Equal(2))
			} else {
				// Without mux, the first rejection refreshes DNS and pooled
				// work connections reuse the fresh config through CONNECT.
				gomega.Expect(queries.Load()).To(gomega.Equal(int32(2)))
				if useProxy {
					gomega.Expect(connects.Load()).To(gomega.BeNumerically(">=", 3))
				}
			}
		},
		ginkgo.Entry("with legacy DNS, authenticated key rotation, and multiplexed reconnect", true, false, "UDP/TCP"),
		ginkgo.Entry("with legacy DNS refresh, HTTP CONNECT, and a non-multiplexed pool", false, true, "UDP/TCP"),
		ginkgo.Entry("with DoT, authenticated key rotation, and multiplexed reconnect", true, false, "DoT"),
		ginkgo.Entry("with DoH refresh and a non-multiplexed pool", false, false, "DoH"),
	)

	ginkgo.DescribeTable("fails before the WebSocket upgrade",
		func(name string, supportECH bool, wantError string) {
			tlsConfig, caPath := testECHTLSConfig(f.TempDirectory)
			key, configList := testECHKey(1, true)
			if supportECH {
				tlsConfig.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{key}
			}
			edge, upgrades := testECHEdge(tlsConfig, http.NotFoundHandler())
			port := edge.Listener.Addr().(*net.TCPAddr).Port
			dnsAddr, queries, _ := testECHDNS(f, "UDP/TCP", port, name, func(int32) []byte { return configList })
			conf := testECHClientConfig(port, "127.0.0.1", name, dnsAddr, caPath)
			frpc, _, err := f.StartFrpc("-c", f.GenerateConfigFile(conf))
			framework.ExpectNoError(err)
			framework.ExpectNoError(frpc.WaitForOutput(wantError, 1, 5*time.Second), frpc.Output())
			gomega.Eventually(frpc.Done()).Should(gomega.BeClosed())
			gomega.Expect(upgrades).NotTo(gomega.Receive())
			gomega.Expect(frpc.CountOutput(wssTLSLog)).To(gomega.BeZero())
			if !supportECH {
				gomega.Expect(queries.Load()).To(gomega.Equal(int32(2)))
			}
		},
		ginkgo.Entry("when the edge rejects ECH", echOriginName, false, "server rejected ECH"),
		ginkgo.Entry("when the inner certificate hostname is invalid", "wrong.example.test", true, "x509: certificate is valid for"),
	)

	ginkgo.DescribeTable("fails closed when the encrypted DNS certificate is untrusted",
		func(protocol string) {
			for _, ech := range []bool{true, false} {
				dnsAddr, queries, addressQueries := testECHDNS(f, protocol, 443, echOriginName, func(int32) []byte { return nil })
				f.SetEnvs(nil)
				conf := testECHClientConfig(443, echOriginName, echOriginName, dnsAddr, "")
				if !ech {
					conf = strings.Replace(conf, "transport.tls.ech.enabled = true", "transport.tls.ech.enabled = false", 1)
				}
				frpc, _, err := f.StartFrpc("-c", f.GenerateConfigFile(conf))
				framework.ExpectNoError(err)
				framework.ExpectNoError(frpc.WaitForOutput("certificate signed by unknown authority", 1, 5*time.Second), frpc.Output())
				gomega.Eventually(frpc.Done()).Should(gomega.BeClosed())
				gomega.Expect(frpc.Output()).To(gomega.ContainSubstring("DNS transport=" + protocol))
				gomega.Expect(queries.Load()).To(gomega.BeZero())
				gomega.Expect(addressQueries.Load()).To(gomega.BeZero())
			}
		},
		ginkgo.Entry("DoT", "DoT"),
		ginkgo.Entry("DoH", "DoH"),
	)

	ginkgo.It("uses independent DNS policies for config directory entries", func() {
		dir := filepath.Join(f.TempDirectory, "clients")
		framework.ExpectNoError(os.Mkdir(dir, 0o700))
		port := f.AllocPort()
		dotAddr, _, dotQueries := testECHDNS(f, "DoT", port, echOriginName, nil)
		plainAddr, _, plainQueries := testECHDNS(f, "UDP/TCP", port, echOriginName, nil)
		for name, resolver := range map[string]string{"dot": dotAddr, "plain": plainAddr} {
			conf := fmt.Sprintf("serverAddr = %q\nserverPort = %d\ndnsServer = %q\n", echOriginName, port, resolver)
			framework.ExpectNoError(os.WriteFile(filepath.Join(dir, name+".toml"), []byte(conf), 0o600))
		}
		frpc, _, err := f.StartFrpc("--config_dir", dir)
		framework.ExpectNoError(err)
		gomega.Eventually(frpc.Done(), 5*time.Second).Should(gomega.BeClosed())
		gomega.Expect(frpc.Output()).To(gomega.ContainSubstring("DNS transport=DoT"))
		gomega.Expect(frpc.Output()).To(gomega.ContainSubstring("DNS transport=UDP/TCP"))
		gomega.Expect(dotQueries.Load()).To(gomega.BeNumerically(">=", 2))
		gomega.Expect(plainQueries.Load()).To(gomega.BeNumerically(">=", 2))
	})

	ginkgo.It("reports ordinary WSS TLS even when the HTTP upgrade fails", func() {
		tlsConfig, _ := testECHTLSConfig(f.TempDirectory)
		tlsConfig.MinVersion = tls.VersionTLS12
		tlsConfig.MaxVersion = tls.VersionTLS12
		edge, upgrades := testECHEdge(tlsConfig, http.NotFoundHandler())
		conf := fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
transport.protocol = "wss"
transport.tls.serverName = %q
log.level = "info"
log.disablePrintColor = true
`, edge.Listener.Addr().(*net.TCPAddr).Port, echOriginName)
		frpc, _, err := f.StartFrpc("-c", f.GenerateConfigFile(conf))
		framework.ExpectNoError(err)
		framework.ExpectNoError(frpc.WaitForOutput("bad status", 1, 5*time.Second), frpc.Output())

		var upgrade echUpgrade
		gomega.Eventually(upgrades).Should(gomega.Receive(&upgrade))
		gomega.Expect(upgrade.tls.Version).To(gomega.Equal(uint16(tls.VersionTLS12)))
		gomega.Expect(upgrade.tls.ECHAccepted).To(gomega.BeFalse())
		expectWSSTLSLog(frpc.Output(), upgrade.tls, false)
		gomega.Expect(frpc.CountOutput(wssTLSLog)).To(gomega.Equal(1))
	})
})

func expectWSSTLSLog(output string, state tls.ConnectionState, certVerified bool) {
	message := fmt.Sprintf("%s, version=%q cipher=%s group=%s alpn=%q echAccepted=%t certVerified=%t",
		wssTLSLog, tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite), state.CurveID,
		state.NegotiatedProtocol, state.ECHAccepted, certVerified)
	gomega.Expect(output).To(gomega.MatchRegexp(`\[I\][^\n]*` + regexp.QuoteMeta(message) + `\r?\n`))
}

func testECHClientConfig(port int, addr, name, dnsAddr, caPath string) string {
	return fmt.Sprintf(`
serverAddr = %q
serverPort = %d
dnsServer = %q
transport.protocol = "wss"
transport.tls.serverName = %q
transport.tls.trustedCaFile = %q
transport.tls.ech.enabled = true
log.level = "info"
log.disablePrintColor = true
`, addr, port, dnsAddr, name, caPath)
}

func testECHKey(id uint8, sendRetry bool) (tls.EncryptedClientHelloKey, []byte) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	framework.ExpectNoError(err)
	// Encode a test ECHConfig. crypto/tls handles both sides of the handshake.
	var config cryptobyte.Builder
	config.AddUint16(0xfe0d)
	config.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(0x0020) // DHKEM(X25519, HKDF-SHA256)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x0001) // HKDF-SHA256
			b.AddUint16(0x0001) // AES-128-GCM
		})
		b.AddUint8(0) // maximum_name_length
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(echPublicName)) })
		b.AddUint16(0) // extensions
	})
	raw := config.BytesOrPanic()
	var list cryptobyte.Builder
	list.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(raw) })
	return tls.EncryptedClientHelloKey{Config: raw, PrivateKey: key.Bytes(), SendAsRetry: sendRetry}, list.BytesOrPanic()
}

func testECHTLSConfig(dir string) (*tls.Config, string) {
	var gen cert.SelfSignedCertGenerator
	outer, err := gen.Generate(echPublicName)
	framework.ExpectNoError(err)
	gen.SetCA(outer.CAKey, outer.CACert)
	inner, err := gen.Generate(echOriginName)
	framework.ExpectNoError(err)
	outerCert, err := tls.X509KeyPair(outer.Cert, outer.Key)
	framework.ExpectNoError(err)
	innerCert, err := tls.X509KeyPair(inner.Cert, inner.Key)
	framework.ExpectNoError(err)
	caPath := filepath.Join(dir, "ech-ca.pem")
	framework.ExpectNoError(os.WriteFile(caPath, outer.CACert, 0o600))
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == echPublicName {
				return &outerCert, nil
			}
			return &innerCert, nil
		},
	}, caPath
}

func testECHEdge(config *tls.Config, backend http.Handler) (*httptest.Server, <-chan echUpgrade) {
	upgrades := make(chan echUpgrade, 32)
	edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn := r.Context().Value(echConnKey{}).(net.Conn)
		select {
		case upgrades <- echUpgrade{conn: conn, tls: *r.TLS, host: r.Host, path: r.URL.Path}:
		default:
		}
		backend.ServeHTTP(w, r)
	}))
	edge.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, echConnKey{}, c)
	}
	edge.TLS = config
	edge.StartTLS()
	ginkgo.DeferCleanup(edge.Close)
	return edge, upgrades
}

func testECHDNS(f *framework.Framework, protocol string, port int, name string, list func(int32) []byte) (
	string, *atomic.Int32, *atomic.Int32,
) {
	count, addresses := new(atomic.Int32), new(atomic.Int32)
	owner := fmt.Sprintf("_%d._https.%s.", port, name)
	if port == 443 {
		owner = dns.Fqdn(name)
	}
	answer := func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg).SetReply(q)
		question := q.Question[0]
		switch {
		case question.Name == owner && question.Qtype == dns.TypeHTTPS:
			reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: owner, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBAlpn{Alpn: []string{"http/1.1"}},
					&dns.SVCBNoDefaultAlpn{},
					&dns.SVCBECHConfig{ECH: list(count.Add(1))},
				},
			}}}
		case question.Name == dns.Fqdn(name) && question.Qtype == dns.TypeA:
			addresses.Add(1)
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(127, 0, 0, 1),
			}}
		case question.Name == dns.Fqdn(name) && question.Qtype == dns.TypeAAAA:
			addresses.Add(1)
		}
		return reply
	}

	var config *tls.Config
	if protocol != "UDP/TCP" {
		var gen cert.SelfSignedCertGenerator
		generated, err := gen.Generate("127.0.0.1")
		framework.ExpectNoError(err)
		certificate, err := tls.X509KeyPair(generated.Cert, generated.Key)
		framework.ExpectNoError(err)
		config = &tls.Config{Certificates: []tls.Certificate{certificate}}
		ca, err := os.CreateTemp(f.TempDirectory, "dns-ca-*.pem")
		framework.ExpectNoError(err)
		_, err = ca.Write(generated.CACert)
		framework.ExpectNoError(err)
		framework.ExpectNoError(ca.Close())
		f.SetEnvs([]string{"SSL_CERT_FILE=" + ca.Name()})
	}
	if protocol == "DoH" {
		doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/dns-query" ||
				r.Header.Get("Content-Type") != "application/dns-message" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			query := new(dns.Msg)
			if err != nil || query.Unpack(body) != nil || len(query.Question) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			payload, err := answer(query).Pack()
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(payload)
		}))
		doh.TLS, doh.EnableHTTP2 = config, true
		doh.StartTLS()
		ginkgo.DeferCleanup(doh.Close)
		return doh.URL + "/dns-query", count, addresses
	}

	ready := make(chan struct{})
	server := &dns.Server{
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			_ = w.WriteMsg(answer(q))
		}),
	}
	var address string
	if protocol == "DoT" {
		listener, err := tls.Listen("tcp4", "127.0.0.1:0", config)
		framework.ExpectNoError(err)
		server.Listener = listener
		address = "tls://" + listener.Addr().String()
	} else {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		framework.ExpectNoError(err)
		server.PacketConn = pc
		address = pc.LocalAddr().String()
	}
	go func() {
		defer ginkgo.GinkgoRecover()
		framework.ExpectNoError(server.ActivateAndServe())
	}()
	ginkgo.DeferCleanup(server.Shutdown)
	gomega.Eventually(ready).Should(gomega.BeClosed())
	return address, count, addresses
}

func testECHConnectProxy(target string) (string, *atomic.Int32) {
	connects := new(atomic.Int32)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upstream, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", target)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err := rw.Flush(); err != nil {
			return
		}
		connects.Add(1)
		go func() {
			defer upstream.Close()
			_, _ = io.Copy(upstream, rw)
		}()
		_, _ = io.Copy(conn, upstream)
	}))
	ginkgo.DeferCleanup(proxy.Close)
	return proxy.URL, connects
}
