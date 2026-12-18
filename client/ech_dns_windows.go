package client

import (
	"errors"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func systemDNSServers() ([]string, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(15 * 1024)
	for range 3 {
		buf := make([]byte, size)
		adapters := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, adapters, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var servers []string
		for adapter := adapters; adapter != nil; adapter = adapter.Next {
			if adapter.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
				ip := server.Address.IP()
				if ip == nil {
					continue
				}
				host := ip.String()
				if ip.To4() == nil && ip.IsLinkLocalUnicast() {
					host += "%" + strconv.FormatUint(uint64(adapter.Ipv6IfIndex), 10)
				}
				address := netpkg.DNSAddress(host)
				if !slices.Contains(servers, address) {
					servers = append(servers, address)
				}
			}
		}
		return servers, nil
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}
