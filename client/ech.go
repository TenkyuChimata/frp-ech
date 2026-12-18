package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	libnet "github.com/fatedier/golib/net"
	"golang.org/x/sync/singleflight"

	"github.com/fatedier/frp/pkg/util/xlog"
)

type echConfigCache struct {
	mu      sync.Mutex
	current *echCachedConfig
	lookup  singleflight.Group
}

type echCachedConfig struct {
	key        string
	configList []byte
	expires    time.Time
}

func (c *echConfigCache) get(ctx context.Context, name, dnsServer string, port int) (*echCachedConfig, error) {
	key := name + "\x00" + dnsServer
	cached := func() *echCachedConfig {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.current != nil && c.current.key == key && time.Now().Before(c.current.expires) {
			return c.current
		}
		return nil
	}
	if entry := cached(); entry != nil {
		return entry, nil
	}
	result := c.lookup.DoChan(key, func() (any, error) {
		if entry := cached(); entry != nil {
			return entry, nil
		}
		start := time.Now()
		configList, ttl, err := lookupECHConfig(ctx, name, dnsServer, port)
		if err != nil {
			return nil, err
		}
		entry := &echCachedConfig{key: key, configList: configList, expires: start.Add(ttl)}
		c.mu.Lock()
		c.current = entry
		c.mu.Unlock()
		return entry, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*echCachedConfig), nil
	}
}

func (c *echConfigCache) replace(old, next *echCachedConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == old {
		c.current = next
	}
}

func (c *defaultConnectorImpl) dialWSSWithECH(addr string, tlsConfig *tls.Config, options []libnet.DialOption) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(c.cfg.Transport.DialServerTimeout)*time.Second)
	defer cancel()
	name, err := echQueryName(tlsConfig.ServerName, c.cfg.ServerPort)
	if err != nil {
		return nil, err
	}
	dnsServer, port := c.cfg.DNSServer, c.cfg.ServerPort
	entry, err := c.ech.get(ctx, name, dnsServer, port)
	if err != nil {
		return nil, fmt.Errorf("discover ECH configuration: %w", err)
	}

	conn, err := dialECH(ctx, addr, tlsConfig, entry.configList, options)
	var rejection *tls.ECHRejectionError
	if !errors.As(err, &rejection) {
		return conn, err
	}

	// Go returns retry configs only after authenticating the ECH provider.
	if retry := rejection.RetryConfigList; len(retry) > 0 && !bytes.Equal(retry, entry.configList) {
		conn, err = dialECH(ctx, addr, tlsConfig, retry, options)
		var next *echCachedConfig
		if err == nil {
			next = &echCachedConfig{key: entry.key, configList: retry, expires: entry.expires}
		}
		c.ech.replace(entry, next)
		if err != nil {
			return nil, fmt.Errorf("retry WSS with ECH: %w", err)
		}
		return conn, nil
	}

	// The provider can reject ECH without sending a replacement. Try fresh DNS
	// once, and keep ECH required on the new connection.
	c.ech.replace(entry, nil)
	fresh, lookupErr := c.ech.get(ctx, name, dnsServer, port)
	if lookupErr != nil {
		return nil, fmt.Errorf("ECH rejected and DNS refresh failed: %w", lookupErr)
	}
	if bytes.Equal(fresh.configList, entry.configList) {
		return nil, err
	}
	conn, err = dialECH(ctx, addr, tlsConfig, fresh.configList, options)
	if errors.As(err, &rejection) {
		c.ech.replace(fresh, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("retry WSS with refreshed ECH configuration: %w", err)
	}
	return conn, nil
}

func dialECH(ctx context.Context, addr string, base *tls.Config, configList []byte, options []libnet.DialOption) (net.Conn, error) {
	if len(configList) == 0 {
		return nil, fmt.Errorf("missing ECH configuration for WSS handshake")
	}
	config := base.Clone()
	config.MinVersion = tls.VersionTLS13
	config.EncryptedClientHelloConfigList = configList
	config.NextProtos = []string{"http/1.1"} // The WebSocket upgrade uses HTTP/1.1.

	var stop func() bool
	// Register cancellation before the proxy and keep it active through the
	// WebSocket upgrade. The established connection outlives this dial context.
	dialOptions := make([]libnet.DialOption, 0, len(options)+2)
	dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
		Hook: func(ctx context.Context, conn net.Conn, _ string) (context.Context, net.Conn, error) {
			stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
			return ctx, conn, nil
		},
	}))
	dialOptions = append(dialOptions, options...)
	dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
		Priority: 100,
		Hook: func(ctx context.Context, conn net.Conn, _ string) (context.Context, net.Conn, error) {
			tlsConn := tls.Client(conn, config)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return ctx, nil, fmt.Errorf("WSS ECH handshake: %w", err)
			}
			xlog.FromContextSafe(ctx).Debugf("WSS negotiated TLS 1.3 with ECH for %s", config.ServerName)
			return ctx, tlsConn, nil
		},
	}))
	conn, err := libnet.DialContext(ctx, addr, dialOptions...)
	if stop != nil {
		stop()
	}
	if ctx.Err() != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ctx.Err()
	}
	return conn, err
}
