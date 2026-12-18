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

func lookupECHConfig(ctx context.Context, name, dnsServer string, port int) ([]byte, time.Duration, error) {
	servers := []string{netpkg.DNSAddress(dnsServer)}
	if dnsServer == "" {
		var err error
		servers, err = systemDNSServers()
		if err != nil {
			return nil, 0, fmt.Errorf("read system DNS servers (use dnsServer to specify one): %w", err)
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
			response, err = queryHTTPS(ctx, name, servers)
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

func queryHTTPS(ctx context.Context, name string, servers []string) (*dns.Msg, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no system DNS servers found; set dnsServer")
	}
	query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
	udp := &dns.Client{Timeout: 2 * time.Second}
	tcp := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	var lastErr error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		response, _, err := udp.ExchangeContext(ctx, query, server)
		if err == nil && response.Truncated {
			response, _, err = tcp.ExchangeContext(ctx, query, server)
		}
		switch {
		case err != nil:
			lastErr = err
		case !response.Response || response.Truncated || response.Opcode != dns.OpcodeQuery || len(response.Question) != 1:
			lastErr = fmt.Errorf("invalid DNS response")
		case response.Question[0].Qtype != dns.TypeHTTPS || response.Question[0].Qclass != dns.ClassINET ||
			!strings.EqualFold(response.Question[0].Name, name):
			lastErr = fmt.Errorf("DNS response question does not match the query")
		case response.Rcode == dns.RcodeSuccess || response.Rcode == dns.RcodeNameError:
			return response, nil
		default:
			lastErr = fmt.Errorf("DNS response code %s (%d)", dns.RcodeToString[response.Rcode], response.Rcode)
		}
	}
	return nil, fmt.Errorf("query HTTPS record for %s: %w", name, lastErr)
}
