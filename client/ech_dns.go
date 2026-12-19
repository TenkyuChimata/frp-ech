package client

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func echQueryName(serverName string, port int) (string, error) {
	name := dns.Fqdn(serverName)
	if name == "." || net.ParseIP(strings.TrimSuffix(name, ".")) != nil {
		return "", fmt.Errorf("ECH requires a DNS name in serverAddr or transport.tls.serverName")
	}
	if port != 443 {
		name = fmt.Sprintf("_%d._https.%s", port, name)
	}
	if _, ok := dns.IsDomainName(name); !ok {
		return "", fmt.Errorf("invalid ECH DNS name %q", name)
	}
	return strings.ToLower(name), nil
}

func lookupECHConfig(ctx context.Context, name string, upstream *netpkg.DNSUpstream, port int) ([]byte, time.Duration, error) {
	upstreams := []*netpkg.DNSUpstream{upstream}
	if upstream == nil {
		servers, err := systemDNSServers()
		if err != nil {
			return nil, 0, fmt.Errorf("read system DNS servers (use dnsServer to specify one): %w", err)
		}
		upstreams = make([]*netpkg.DNSUpstream, 0, len(servers))
		for _, server := range servers {
			resolver, err := netpkg.NewDNSUpstream(server, nil)
			if err != nil {
				return nil, 0, fmt.Errorf("invalid system DNS server: %w", err)
			}
			upstreams = append(upstreams, resolver)
		}
	}

	const maxAliases = 8
	seen := make(map[string]bool)
	var response *dns.Msg
	ttl := ^uint32(0)
	for range maxAliases + 1 {
		name = strings.ToLower(name)
		if seen[name] {
			return nil, 0, fmt.Errorf("DNS alias loop at %s", name)
		}
		seen[name] = true

		record := findECHRecord(response, name, port)
		if record == nil {
			var err error
			response, err = queryHTTPS(ctx, name, upstreams)
			if err != nil {
				return nil, 0, err
			}
			record = findECHRecord(response, name, port)
			if record == nil {
				return nil, 0, fmt.Errorf("no compatible HTTPS record with an ECH configuration for %s", name)
			}
		}
		ttl = min(ttl, record.ttl)
		if len(record.configList) > 0 {
			return record.configList, time.Duration(ttl) * time.Second, nil
		}
		name = record.alias
		if name == "." {
			return nil, 0, fmt.Errorf("HTTPS alias indicates the service is unavailable")
		}
	}
	return nil, 0, fmt.Errorf("too many DNS aliases for ECH")
}

type echRecord struct {
	alias      string
	configList []byte
	ttl        uint32
}

func findECHRecord(response *dns.Msg, name string, port int) *echRecord {
	if response == nil {
		return nil
	}
	var record *echRecord
	var priority uint16
	for _, answer := range response.Answer {
		header := answer.Header()
		if header.Class != dns.ClassINET || !strings.EqualFold(header.Name, name) {
			continue
		}
		switch rr := answer.(type) {
		case *dns.CNAME:
			return &echRecord{alias: rr.Target, ttl: header.Ttl}
		case *dns.HTTPS:
			if rr.Priority == 0 {
				return &echRecord{alias: rr.Target, ttl: header.Ttl}
			}
			if record != nil && rr.Priority >= priority {
				continue
			}
			if configList := echServiceConfig(rr, port); len(configList) > 0 {
				record = &echRecord{configList: configList, ttl: header.Ttl}
				priority = rr.Priority
			}
		}
	}
	return record
}

func echServiceConfig(rr *dns.HTTPS, port int) []byte {
	var configList []byte
	allowDefaultALPN, http1 := true, false
	for _, value := range rr.Value {
		switch param := value.(type) {
		case *dns.SVCBECHConfig:
			configList = param.ECH
		case *dns.SVCBPort:
			if int(param.Port) != port {
				return nil
			}
		case *dns.SVCBAlpn:
			for _, alpn := range param.Alpn {
				http1 = http1 || alpn == "http/1.1"
			}
		case *dns.SVCBNoDefaultAlpn:
			allowDefaultALPN = false
		case *dns.SVCBMandatory:
			for _, key := range param.Code {
				switch key {
				case dns.SVCB_ECHCONFIG, dns.SVCB_PORT, dns.SVCB_ALPN, dns.SVCB_NO_DEFAULT_ALPN:
				default:
					return nil
				}
			}
		}
	}
	if !allowDefaultALPN && !http1 {
		return nil
	}
	return configList
}

func queryHTTPS(ctx context.Context, name string, upstreams []*netpkg.DNSUpstream) (*dns.Msg, error) {
	if len(upstreams) == 0 {
		return nil, fmt.Errorf("no system DNS servers found; set dnsServer")
	}
	query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
	var lastErr error
	for _, upstream := range upstreams {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		response, err := upstream.Exchange(ctx, query)
		if err != nil {
			lastErr = err
			continue
		}
		if response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError {
			return response, nil
		}
		lastErr = fmt.Errorf("DNS response code %s (%d)", dns.RcodeToString[response.Rcode], response.Rcode)
	}
	return nil, fmt.Errorf("query HTTPS record for %s: %w", name, lastErr)
}
