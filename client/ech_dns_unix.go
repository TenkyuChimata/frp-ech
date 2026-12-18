//go:build !windows

package client

import (
	"net"

	"github.com/miekg/dns"
)

func systemDNSServers() ([]string, error) {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	for i, server := range config.Servers {
		config.Servers[i] = net.JoinHostPort(server, config.Port)
	}
	return config.Servers, nil
}
