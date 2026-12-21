package openvpn

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLiveAdapterDNSOverridesRegistry(t *testing.T) {
	resolver := func(ip string) *windows.IpAdapterDnsServerAdapter {
		sa := new(syscall.RawSockaddrAny)
		v4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa))
		v4.Family = windows.AF_INET
		v4.Addr = netip.MustParseAddr(ip).As4()
		return &windows.IpAdapterDnsServerAdapter{
			Address: windows.SocketAddress{Sockaddr: sa, SockaddrLength: int32(unsafe.Sizeof(*v4))},
		}
	}
	primary, secondary := resolver("10.0.5.9"), resolver("10.0.5.1")
	primary.Next = secondary
	secondary.Next = resolver("10.0.5.9")
	suffix, err := windows.UTF16PtrFromString("CORP.test.")
	if err != nil {
		t.Fatal(err)
	}
	aa := &windows.IpAdapterAddresses{
		IfIndex: 52, Luid: 11223344, FirstDnsServerAddress: primary,
		DnsSuffix: suffix, OperStatus: windows.IfOperStatusUp,
	}
	read := func() RawAdapterInfo {
		return adapterInfo(aa, "guid", nil, []string{"192.0.2.53"}, []string{"stale.test"})
	}
	got := read()
	if got.LUID != aa.Luid || got.IfIndex != aa.IfIndex || !got.OperUp ||
		!slices.Equal(got.DNSServers, []string{"10.0.5.9", "10.0.5.1"}) ||
		!slices.Equal(got.DNSSuffixes, []string{".corp.test"}) {
		t.Fatalf("live resolver order or identity lost: %+v", got)
	}
	aa.FirstDnsServerAddress = resolver("127.0.0.1")
	if got := read(); len(got.DNSServers) != 0 {
		t.Fatalf("replaced a local-only resolver with stale DHCP entries: %v", got.DNSServers)
	}
	aa.FirstDnsServerAddress, aa.DnsSuffix = nil, nil
	if got = read(); !slices.Equal(got.DNSServers, []string{"192.0.2.53"}) ||
		!slices.Equal(got.DNSSuffixes, []string{".stale.test"}) {
		t.Fatalf("missing registry fallback: %+v", got)
	}
}

func TestDecodeWindowsIPv4Routes(t *testing.T) {
	table := make([]byte, 4)
	row := func(address, mask string, index, kind uint32) {
		dst := netip.MustParseAddr(address).As4()
		bits := netip.MustParseAddr(mask).As4()
		record := make([]byte, 56)
		copy(record[0:4], dst[:])
		copy(record[4:8], bits[:])
		binary.LittleEndian.PutUint32(record[16:20], index)
		binary.LittleEndian.PutUint32(record[20:24], kind)
		table = append(table, record...)
		binary.LittleEndian.PutUint32(table[:4], binary.LittleEndian.Uint32(table[:4])+1)
	}
	row("10.77.3.0", "255.255.255.0", 42, 3)
	row("0.0.0.0", "0.0.0.0", 42, 4)
	row("0.0.0.0", "128.0.0.0", 42, 4)
	row("128.0.0.0", "128.0.0.0", 42, 4)
	row("192.0.2.93", "255.255.255.255", 42, 4)
	row("198.51.100.0", "255.255.255.0", 260, 4)
	row("198.51.100.0", "255.255.255.0", 42, 2)
	row("203.0.113.0", "255.0.255.0", 42, 3)
	row("224.0.0.0", "240.0.0.0", 42, 3)
	got := decodeIPv4Routes(table)
	if len(got) != 2 || !slices.Equal(got[42], []string{"10.77.3.0/24", "192.0.2.93/32"}) ||
		!slices.Equal(got[260], []string{"198.51.100.0/24"}) {
		t.Fatalf("wrong route byte order, adapter or scope: %v", got)
	}
	if decodeIPv4Routes(table[:len(table)-1]) != nil || decodeIPv4Routes(table[:3]) != nil {
		t.Fatal("accepted partial Windows route table")
	}
}
