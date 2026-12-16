package nextdns

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// deviceFile is one on-disk source of device names.
type deviceFile struct {
	path   string
	format string

	// lastErr is the previous read error, so a source that stays unreadable is
	// reported once rather than on every refresh. Only touched from refresh,
	// which is serial: start calls it before spawning the ticker that owns
	// every later call.
	lastErr string
}

// supportedFormats lists the accepted device_names formats.
var supportedFormats = map[string]bool{
	"hosts":   true,
	"dnsmasq": true,
	"dhcpd":   true,
}

func newDeviceFile(format, path string) (*deviceFile, error) {
	if !supportedFormats[format] {
		return nil, fmt.Errorf("unknown device_names format %q, expected hosts, dnsmasq or dhcpd", format)
	}
	return &deviceFile{path: path, format: format}, nil
}

func (f *deviceFile) read() (map[netip.Addr]deviceInfo, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()

	switch f.format {
	case "hosts":
		return parseHosts(fh)
	case "dnsmasq":
		return parseDnsmasqLeases(fh)
	default:
		return parseDHCPDLeases(fh)
	}
}

// parseHosts reads an /etc/hosts style file: "IP name [alias...]".
func parseHosts(r io.Reader) (map[netip.Addr]deviceInfo, error) {
	out := map[netip.Addr]deviceInfo{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		out[addr.Unmap()] = deviceInfo{name: fields[1]}
	}
	return out, s.Err()
}

// parseDnsmasqLeases reads a dnsmasq lease file. Each line is
// "<expiry> <mac> <ip> <hostname> <client-id>", with "*" for an unknown field.
func parseDnsmasqLeases(r io.Reader) (map[netip.Addr]deviceInfo, error) {
	out := map[netip.Addr]deviceInfo{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 {
			continue
		}
		addr, err := netip.ParseAddr(fields[2])
		if err != nil {
			continue
		}
		info := deviceInfo{}
		if fields[3] != "*" {
			info.name = fields[3]
		}
		if mac, macErr := net.ParseMAC(fields[1]); macErr == nil {
			info.mac = mac
		}
		out[addr.Unmap()] = info
	}
	return out, s.Err()
}

// parseDHCPDLeases reads an ISC dhcpd leases file. Only the last lease block for
// an address matters, and dhcpd appends, so later blocks overwrite earlier ones.
//
// A lease can contain event blocks such as "on commit { ... }", so the lease
// ends at the brace that matches its opening one, not at the first "}". Only
// statements directly inside the lease are read; anything in a nested block
// belongs to that block.
//
// dhcpd also appends a block when a lease ends. If the last block for an
// address is free, expired, released or abandoned, the address no longer
// belongs to the device named in the earlier blocks, so it is dropped.
func parseDHCPDLeases(r io.Reader) (map[netip.Addr]deviceInfo, error) {
	out := map[netip.Addr]deviceInfo{}

	var (
		cur     netip.Addr
		info    deviceInfo
		state   string
		depth   int
		inLease bool
	)
	finish := func() {
		inLease = false
		switch state {
		case "", "active", "bootp":
			if info.name != "" || len(info.mac) > 0 {
				out[cur] = info
			}
		default:
			delete(out, cur)
		}
	}

	s := bufio.NewScanner(r)
	for s.Scan() {
		line, opens, closes := scanDHCPDLine(s.Text())

		if strings.HasPrefix(line, "lease ") && opens > 0 {
			fields := strings.Fields(line)
			addr, err := netip.ParseAddr(fields[1])
			if err != nil {
				// Do not leave the previous lease open, or the fields that
				// follow get attributed to the previous lease's address.
				inLease = false
				continue
			}
			cur, info, state, inLease = addr.Unmap(), deviceInfo{}, "", true
			depth = opens - closes
			if depth <= 0 {
				finish()
			}
			continue
		}
		if !inLease {
			continue
		}

		if depth == 1 {
			readDHCPDStatement(line, &info, &state)
		}
		depth += opens - closes
		if depth <= 0 {
			finish()
		}
	}
	return out, s.Err()
}

// readDHCPDStatement applies one statement from directly inside a lease block.
func readDHCPDStatement(line string, info *deviceInfo, state *string) {
	value := func(prefix string) string {
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, prefix), ";"))
	}
	switch {
	case strings.HasPrefix(line, "client-hostname "):
		info.name = unquote(value("client-hostname "))

	case strings.HasPrefix(line, "hostname "):
		if info.name == "" {
			info.name = unquote(value("hostname "))
		}

	case strings.HasPrefix(line, "hardware ethernet "):
		if mac, err := net.ParseMAC(value("hardware ethernet ")); err == nil {
			info.mac = mac
		}

	case strings.HasPrefix(line, "binding state "):
		*state = value("binding state ")
	}
}

// scanDHCPDLine trims a line of a dhcpd leases file, cuts any comment, and
// counts the braces in it. Quoted strings are skipped for both: a client picks
// its own hostname, so a "#" or "}" inside one is data, not syntax.
func scanDHCPDLine(raw string) (line string, opens, closes int) {
	end := len(raw)
	inQuote, escaped := false, false
scan:
	for i := range len(raw) {
		c := raw[i]
		switch {
		case escaped:
			escaped = false
		case inQuote && c == '\\':
			escaped = true
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '#':
			end = i
			break scan
		case c == '{':
			opens++
		case c == '}':
			closes++
		}
	}
	return strings.TrimSpace(raw[:end]), opens, closes
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// readARP reads the kernel ARP table so that a device keeps a stable identity
// across DHCP lease changes. Linux only; on other platforms the file is simply
// absent and MAC based identity degrades to IP based identity.
func readARP(path string) (map[netip.Addr]deviceInfo, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()

	out := map[netip.Addr]deviceInfo{}
	s := bufio.NewScanner(fh)
	if s.Scan() { // header: "IP address HW type Flags HW address Mask Device"
		_ = s.Text()
	}
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 {
			continue
		}
		// Flags 0x0 means the entry is incomplete and its MAC is not valid. An
		// unparsable flags field is not a reason to trust the row either.
		flags, parseErr := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 32)
		if parseErr != nil || flags == 0 {
			continue
		}
		addr, parseErr := netip.ParseAddr(fields[0])
		if parseErr != nil {
			continue
		}
		mac, parseErr := net.ParseMAC(fields[3])
		if parseErr != nil || isZeroMAC(mac) {
			continue
		}
		out[addr.Unmap()] = deviceInfo{mac: mac}
	}
	return out, s.Err()
}

func isZeroMAC(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}
