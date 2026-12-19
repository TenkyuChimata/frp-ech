package client

import (
	"context"
	"fmt"
	"net"
	"sync"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

// Standard-library and dependency dialers share the process default resolver.
// Install its hook once and prevent active services from changing one another's
// DNS policy. frpc runs each --config_dir entry in its own process.
var clientDNS struct {
	sync.Mutex
	system   *net.Resolver
	upstream *netpkg.DNSUpstream
	config   string
	users    int
}

// UseDNS activates the frpc DNS policy. Call the returned release function
// once the caller has stopped doing lookups.
func UseDNS(config string) (*netpkg.DNSUpstream, func(), error) {
	clientDNS.Lock()
	defer clientDNS.Unlock()

	switch {
	case clientDNS.users > 0:
		if config != clientDNS.config {
			return nil, nil, fmt.Errorf("frpc services in the same process must use the same dnsServer")
		}
	case config != "":
		bootstrap := clientDNS.system
		if bootstrap == nil {
			bootstrap = net.DefaultResolver
		}
		upstream, err := netpkg.NewDNSUpstream(config, bootstrap)
		if err != nil {
			return nil, nil, fmt.Errorf("dnsServer: %w", err)
		}
		clientDNS.upstream = upstream
		if clientDNS.system == nil {
			clientDNS.system = bootstrap
			net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: dialClientDNS}
		}
	default:
		clientDNS.upstream = nil
	}

	clientDNS.config = config
	clientDNS.users++
	return clientDNS.upstream, releaseClientDNS, nil
}

func releaseClientDNS() {
	clientDNS.Lock()
	clientDNS.users--
	var upstream *netpkg.DNSUpstream
	if clientDNS.users == 0 {
		// Keep the closed upstream in the resolver until the next startup.
		// Late lookups during shutdown must still fail closed.
		upstream = clientDNS.upstream
	}
	clientDNS.Unlock()

	if upstream != nil {
		upstream.Close()
	}
}

func dialClientDNS(ctx context.Context, network, address string) (net.Conn, error) {
	clientDNS.Lock()
	upstream, system := clientDNS.upstream, clientDNS.system
	clientDNS.Unlock()

	if upstream != nil {
		return upstream.Dial(ctx, network, address)
	}
	if system.Dial != nil {
		return system.Dial(ctx, network, address)
	}
	return (&net.Dialer{Resolver: system}).DialContext(ctx, network, address)
}
