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
		func(mux, useProxy bool) {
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
			dnsAddr, queries := testECHDNS(port, echOriginName, func(n int32) []byte {
				if mux || n == 1 {
					return oldList
				}
				return newList
			})

			remotePort := f.AllocPort()
			conf := testECHClientConfig(port, echOriginName, dnsAddr, caPath) + fmt.Sprintf("\ntransport.tcpMux = %t\ntransport.poolCount = 2\n", mux)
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
				gomega.Expect(connects.Load()).To(gomega.BeNumerically(">=", 3))
			}
		},
		ginkgo.Entry("with authenticated key rotation and multiplexed reconnect", true, false),
		ginkgo.Entry("with DNS refresh, HTTP CONNECT, and a non-multiplexed pool", false, true),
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
			dnsAddr, queries := testECHDNS(port, name, func(int32) []byte { return configList })
			conf := testECHClientConfig(port, name, dnsAddr, caPath)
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

func testECHClientConfig(port int, name, dnsAddr, caPath string) string {
	return fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
dnsServer = %q
transport.protocol = "wss"
transport.tls.serverName = %q
transport.tls.trustedCaFile = %q
transport.tls.ech.enabled = true
log.level = "info"
log.disablePrintColor = true
`, port, dnsAddr, name, caPath)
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

func testECHDNS(port int, name string, list func(int32) []byte) (string, *atomic.Int32) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	framework.ExpectNoError(err)
	ready := make(chan struct{})
	count := new(atomic.Int32)
	owner := fmt.Sprintf("_%d._https.%s.", port, name)
	server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }}
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		if q.Question[0].Name == owner && q.Question[0].Qtype == dns.TypeHTTPS {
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
		}
		_ = w.WriteMsg(reply)
	})
	go func() {
		defer ginkgo.GinkgoRecover()
		framework.ExpectNoError(server.ActivateAndServe())
	}()
	ginkgo.DeferCleanup(server.Shutdown)
	gomega.Eventually(ready).Should(gomega.BeClosed())
	return pc.LocalAddr().String(), count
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
