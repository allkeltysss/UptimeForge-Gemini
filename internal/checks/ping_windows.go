package checks

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows has no unprivileged ICMP socket, and a raw one is for
// administrators, which the agent's service is not. The IP Helper API, the
// one ping.exe uses, is for everyone.
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
)

// openPing readies echoes to ip: ping sends one and waits for its reply (the
// system numbers the echoes itself). A call cannot be interrupted, but it
// waits no longer than ctx's deadline.
func openPing(ctx context.Context, ip net.IP) (ping func(seq int) (time.Duration, error), done func(), err error) {
	create := procIcmpCreateFile
	if ip.To4() == nil {
		create = procIcmp6CreateFile
	}
	h, _, err := create.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, nil, err
	}
	return func(int) (time.Duration, error) { return sendEcho(h, ip, pingWait(ctx)) },
		func() { procIcmpCloseHandle.Call(h) }, nil
}

// Where an echo reply keeps its IP_STATUS: after the address in
// ICMP_ECHO_REPLY (4 bytes) and in ICMPV6_ECHO_REPLY (26, padded).
const (
	statusOffset4 = 4
	statusOffset6 = 28
)

func sendEcho(h uintptr, ip net.IP, wait time.Duration) (time.Duration, error) {
	if wait < time.Millisecond {
		return 0, os.ErrDeadlineExceeded
	}
	data := []byte("UptimeForge")
	reply := make([]uint64, 64) // the reply, the data and an ICMP error with room to spare; aligned
	size := uintptr(len(reply) * 8)
	statusAt := statusOffset4
	var n uintptr
	var err error
	start := time.Now()
	if v4 := ip.To4(); v4 != nil {
		n, _, err = procIcmpSendEcho.Call(h, uintptr(binary.LittleEndian.Uint32(v4)),
			uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
			uintptr(unsafe.Pointer(&reply[0])), size, uintptr(wait.Milliseconds()))
	} else {
		statusAt = statusOffset6
		src := windows.RawSockaddrInet6{Family: windows.AF_INET6} // any address
		dst := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		copy(dst.Addr[:], ip.To16())
		n, _, err = procIcmp6SendEcho2.Call(h, 0, 0, 0,
			uintptr(unsafe.Pointer(&src)), uintptr(unsafe.Pointer(&dst)),
			uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
			uintptr(unsafe.Pointer(&reply[0])), size, uintptr(wait.Milliseconds()))
	}
	rtt := time.Since(start)
	if n == 0 {
		var code windows.Errno
		if errors.As(err, &code) {
			if e := echoError(uint32(code)); e != nil {
				return 0, e
			}
		}
		return 0, err
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&reply[0])), size)
	status := binary.LittleEndian.Uint32(b[statusAt:])
	runtime.KeepAlive(reply)
	if status != 0 {
		if e := echoError(status); e != nil {
			return 0, e
		}
		return 0, windows.Errno(status)
	}
	return rtt, nil
}

// echoError is what an IP_STATUS of a failed echo means; nil if it is not
// one that says how the network answered.
func echoError(status uint32) error {
	switch status {
	case 11002, 11003, 11004, 11005: // IP_DEST_NET, _HOST, _PROT, _PORT_UNREACHABLE
		return errICMPUnreachable
	case 11010, 11013: // IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_TRANSIT
		return os.ErrDeadlineExceeded
	}
	return nil
}
