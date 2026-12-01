package safety

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// PIIFilter detects and redacts personally identifiable information.
type PIIFilter struct {
	patterns []piiPattern
}

type piiPattern struct {
	name    string
	re      *regexp.Regexp
	replace string
	filter  func(match string) bool // optional: return true to KEEP the match (skip redaction)
	// redact, when set, replaces re/filter/replace entirely. Used for patterns
	// that need surrounding context or real parsing rather than a regex alone.
	redact func(text string) string
}

// privateIPNets are RFC 1918 private ranges + localhost — these are infrastructure
// addresses, not customer PII, and are essential for debugging.
var privateIPNets = func() []*net.IPNet {
	cidrs := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, n, _ := net.ParseCIDR(cidr)
		nets = append(nets, n)
	}
	return nets
}()

// isPrivateIP returns true if the IP is in a private/internal range.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range privateIPNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// NewPIIFilter creates a PII filter with default patterns.
func NewPIIFilter() *PIIFilter {
	return &PIIFilter{
		patterns: []piiPattern{
			{
				// Runs before ipv4 so an IPv4-mapped address (::ffff:192.0.2.1)
				// is redacted as one token rather than leaving "::ffff:" behind.
				name:   "ipv6",
				redact: redactIPv6,
			},
			{
				name:    "email",
				re:      regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`),
				replace: "[REDACTED_EMAIL]",
			},
			{
				name:    "ssn",
				re:      regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
				replace: "[REDACTED_SSN]",
			},
			{
				name:    "credit_card",
				re:      regexp.MustCompile(`\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`),
				replace: "[REDACTED_CC]",
				// Only redact 16-digit numbers that pass Luhn validation.
				// In production logs, trace IDs, transaction IDs, and Kafka keys
				// are often 16 digits — redacting them as [REDACTED_CC] makes
				// incident investigation impossible. Real credit card numbers
				// always pass Luhn; random 16-digit numbers fail ~90% of the time.
				filter: func(match string) bool { return !luhnValid(match) },
			},
			{
				// Amex cards use 15 digits in 4-6-5 grouping (e.g. 3782-822463-10005).
				// The main credit_card pattern only catches 16-digit (4-4-4-4) cards,
				// leaving Amex numbers unredacted — a compliance gap.
				name:    "credit_card_amex",
				re:      regexp.MustCompile(`\b\d{4}[- ]?\d{6}[- ]?\d{5}\b`),
				replace: "[REDACTED_CC]",
				filter:  func(match string) bool { return !luhnValid(match) },
			},
			{
				name: "ipv4",
				// Match all IPv4 addresses, but the filter preserves private/internal ranges
				// (10.x, 172.16-31.x, 192.168.x, 127.x) because they are infrastructure
				// addresses essential for debugging, not customer PII.
				re:      regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b`),
				replace: "[REDACTED_IP]",
				filter:  isPrivateIP,
			},
			{
				name:    "jwt",
				re:      regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
				replace: "[REDACTED_JWT]",
			},
			{
				name:    "bearer_token",
				re:      regexp.MustCompile(`Bearer\s+[A-Za-z0-9._~+/=\-]+`),
				replace: "Bearer [REDACTED]",
			},
		},
	}
}

func (f *PIIFilter) Without(names ...string) *PIIFilter {
	skip := make(map[string]bool, len(names))
	for _, n := range names {
		skip[n] = true
	}
	out := &PIIFilter{}
	for _, p := range f.patterns {
		if !skip[p.name] {
			out.patterns = append(out.patterns, p)
		}
	}
	return out
}

// Redact replaces PII patterns in text with redaction markers.
func (f *PIIFilter) Redact(text string) string {
	for _, p := range f.patterns {
		text = replaceFiltered(text, p)
	}
	return text
}

// RedactWithCount replaces PII patterns and returns the count of distinct
// pattern types that matched. Useful for audit logging without leaking content.
func (f *PIIFilter) RedactWithCount(text string) (string, int) {
	count := 0
	for _, p := range f.patterns {
		newText := replaceFiltered(text, p)
		if newText != text {
			count++
		}
		text = newText
	}
	return text, count
}

// luhnValid checks if a numeric string (with optional dashes/spaces) passes the
// Luhn algorithm. All valid credit card numbers pass Luhn; most random 16-digit
// numbers (trace IDs, transaction IDs) do not. This reduces PII false positives
// from ~100% to ~10% in production logging environments.
func luhnValid(s string) bool {
	// Strip separators
	var digits []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false // not a plausible card length
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// replaceFiltered applies a PII pattern, respecting the optional filter function.
// If filter returns true for a match, that match is preserved (not redacted).
func replaceFiltered(text string, p piiPattern) string {
	if p.redact != nil {
		return p.redact(text)
	}
	if p.filter == nil {
		return p.re.ReplaceAllString(text, p.replace)
	}
	return p.re.ReplaceAllStringFunc(text, func(match string) string {
		if p.filter(match) {
			return match // keep it
		}
		return p.replace
	})
}

// ipv6Candidate finds runs of hex digits, colons and dots that contain at least
// two colons, with an optional %zone suffix. It is deliberately loose: every
// candidate is then confirmed with netip.ParseAddr, so the regex only has to
// avoid missing real addresses, not avoid false positives.
var ipv6Candidate = regexp.MustCompile(`[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*:[0-9A-Fa-f.:]*(?:%[0-9A-Za-z_.~\-]+)?`)

// redactIPv6 replaces public IPv6 addresses with [REDACTED_IP], the same marker
// the ipv4 pattern uses. Handled forms: full, compressed (::), IPv4-mapped
// (::ffff:a.b.c.d), bracketed ([addr]:port, brackets included in the
// replacement) and zone IDs (fe80::1%eth0).
//
// Kept as-is, mirroring isPrivateIP for IPv4: loopback (::1), unspecified (::),
// unique-local fc00::/7, link-local fe80::/10, and IPv4-mapped addresses whose
// IPv4 part is private.
//
// False-positive guards: the candidate must parse as an IPv6 address, must not
// be glued to an identifier (std::string, Foo::bar), must contain a decimal
// digit (every global unicast address does; hex words like cafe::babe do not
// need to), and must not be eight 1-2 digit groups without "::" (MAC/EUI-64
// and byte dumps). Clock times (12:34:56), MACs (00:1a:2b:3c:4d:5e), file:line
// (main.go:47), UUIDs and hashes do not parse as IPv6.
func redactIPv6(text string) string {
	if strings.Count(text, ":") < 2 {
		return text
	}
	locs := ipv6Candidate.FindAllStringIndex(text, -1)
	if locs == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start, end, ok := matchIPv6(text, loc[0], loc[1])
		if !ok {
			continue
		}
		// Bracketed form: replace "[addr]" as a whole.
		if start > 0 && text[start-1] == '[' && end < len(text) && text[end] == ']' {
			start--
			end++
		}
		b.WriteString(text[last:start])
		b.WriteString("[REDACTED_IP]")
		last = end
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// matchIPv6 narrows a candidate run to the public IPv6 address it holds, if any.
func matchIPv6(text string, start, end int) (int, int, bool) {
	// A single leading colon is a separator ("addr:2001:db8::1"), not part of
	// the address; "::" may start one.
	if strings.HasPrefix(text[start:end], ":") && !strings.HasPrefix(text[start:end], "::") {
		start++
	}
	// A trailing full stop ends a sentence; an address never ends with ".".
	for end > start && text[end-1] == '.' {
		end--
	}
	// Redaction runs on JSON-encoded tool results, so a log line's "\n" or a
	// "\u003e" escape can sit directly before the address.
	leftOK := !isWordByte(text, start-1) || isJSONEscape(text, start-1)
	if start >= 2 && text[start-2:start] == "\\u" && end-start > 4 {
		start += 4
		leftOK = true
	}
	if !leftOK || isWordByte(text, end) {
		return 0, 0, false
	}
	addr, ok := parseIPv6(text[start:end])
	if !ok && strings.HasSuffix(text[start:end], ":") && !strings.HasSuffix(text[start:end], "::") {
		// "2001:db8::1: connection reset" — drop the separator colon.
		end--
		addr, ok = parseIPv6(text[start:end])
	}
	if !ok || keepIPv6(addr) {
		return 0, 0, false
	}
	return start, end, true
}

func parseIPv6(s string) (netip.Addr, bool) {
	host := s
	if i := strings.IndexByte(s, '%'); i >= 0 {
		host = s[:i]
	}
	if strings.Count(host, ":") < 2 || !strings.ContainsAny(host, "0123456789") || looksLikeMAC(host) {
		return netip.Addr{}, false
	}
	// Parse without the zone so an unusual interface name never hides a real
	// address; the zone is still replaced along with it.
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() {
		return netip.Addr{}, false
	}
	return addr, true
}

// looksLikeMAC reports eight colon-separated groups of one or two hex digits,
// which parse as IPv6 but are EUI-64 identifiers or byte dumps in practice.
func looksLikeMAC(s string) bool {
	if strings.Contains(s, "::") || strings.Contains(s, ".") {
		return false
	}
	groups := strings.Split(s, ":")
	if len(groups) != 8 {
		return false
	}
	for _, g := range groups {
		if len(g) > 2 {
			return false
		}
	}
	return true
}

// keepIPv6 mirrors isPrivateIP: infrastructure addresses stay visible.
func keepIPv6(addr netip.Addr) bool {
	if addr.Is4In6() {
		return isPrivateIP(addr.Unmap().String())
	}
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func isWordByte(text string, i int) bool {
	if i < 0 || i >= len(text) {
		return false
	}
	c := text[i]
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isJSONEscape reports whether text[i] is the letter of a \n, \r or \t escape.
func isJSONEscape(text string, i int) bool {
	if i < 1 || text[i-1] != '\\' {
		return false
	}
	switch text[i] {
	case 'n', 'r', 't':
		return true
	}
	return false
}
