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
				// Public IPv4 addresses. Private/internal ranges (10.x, 172.16-31.x,
				// 192.168.x, 127.x) are kept: they are infrastructure addresses
				// essential for debugging, not customer PII.
				name:   "ipv4",
				redact: redactIPv4,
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
// Only routable client space is redacted: global unicast 2000::/3, plus
// IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::/96) addresses whose
// embedded IPv4 is public. Everything else is left alone, mirroring isPrivateIP
// for IPv4: loopback (::1), unspecified (::, so ":::8080" listen addresses),
// unique-local fc00::/7, link-local fe80::/10, multicast ff00::/8, private
// mapped IPv4, and short tokens that merely look like addresses (5::dec,
// 10::20, ab12::).
//
// Known gaps, deliberately not changed: an unbracketed port is swallowed with
// the address ("dial tcp 2a02:c7f::1:443: connect" becomes
// "[REDACTED_IP]: connect"); reverse-DNS nibble names (1.0.0.0...ip6.arpa) and
// un-colonised 32-hex forms are not detected.
//
// False-positive guards: the candidate must parse as an IPv6 address, must not
// be glued to an identifier (std::string, Foo::bar), must contain a decimal
// digit (every global unicast address does; hex words like cafe::babe do not
// need to), and must not be eight 1-2 digit groups without "::" (MAC/EUI-64
// and byte dumps). Clock times (12:34:56), MACs (00:1a:2b:3c:4d:5e), file:line
// (main.go:47), UUIDs and hashes do not parse as IPv6.
func redactIPv6(text string) string {
	// Encoded first, so a mixed form ("2001%3Adb8::1") is seen whole.
	return redactIPv6Plain(redactIPv6Encoded(text))
}

func redactIPv6Plain(text string) string {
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
		for _, sp := range matchIPv6(text, loc[0], loc[1]) {
			start, end := sp.start, sp.end
			// Bracketed form: replace "[addr]" as a whole.
			if start > 0 && text[start-1] == '[' && end < len(text) && text[end] == ']' {
				start--
				end++
			}
			b.WriteString(text[last:start])
			b.WriteString("[REDACTED_IP]")
			last = end
		}
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// ipv6Verdict is what matchIPv6At found in a candidate.
type ipv6Verdict int

const (
	ipv6None   ipv6Verdict = iota // not an address, or not routable client space
	ipv6Keep                      // an infrastructure address: leave it alone
	ipv6Redact                    // a routable address
)

// maxLabelSkips bounds how many "label:" prefixes matchIPv6 tries to drop, so
// a long colon-separated run (a fingerprint, a byte dump) stays linear.
const maxLabelSkips = 8

// ipv6Span is a byte range of text holding one address to redact.
type ipv6Span struct{ start, end int }

// matchIPv6 narrows a candidate run to the routable IPv6 addresses it holds.
func matchIPv6(text string, start, end int) []ipv6Span {
	s, e, v := matchIPv6At(text, start, end, false)
	switch v {
	case ipv6Redact:
		return []ipv6Span{{s, e}}
	case ipv6Keep:
		return nil
	}
	// "user_2a02:c7f::1", "0x2a02:...", "abc2001:db8::1": the address is glued
	// to a word, or its first group has more than four characters. Its first
	// hextet is the trailing hex run of that group.
	if c := strings.IndexByte(text[start:end], ':'); c > 0 {
		c += start
		_, ok := leftBoundary(text, start, end)
		if !ok || c-start > 4 {
			for l := min(c-start, 4); l >= 1; l-- {
				if !allHex(text[c-l : c]) {
					break
				}
				if s, e, v := matchIPv6At(text, c-l, end, true); v == ipv6Redact {
					return []ipv6Span{{s, e}}
				}
			}
		}
	}
	// "src:2001:db8::1", "added:2001:db8:0:0:0:0:0:1": a key that ends in hex
	// letters is glued to the address by its colon. Retry after each single
	// colon; an address that was recognised and kept is never re-split. The
	// text left of the colon may itself be an address ("2001:db8::1:2001:db8::2").
	for i, tries := start+1, 0; i < end-1 && tries < maxLabelSkips; i++ {
		if text[i] != ':' || text[i-1] == ':' || text[i+1] == ':' {
			continue
		}
		tries++
		s, e, v := matchIPv6At(text, i+1, end, true)
		switch v {
		case ipv6Keep:
			return nil
		case ipv6Redact:
			if hs, he, hv := matchIPv6At(text, start, i, false); hv == ipv6Redact {
				return []ipv6Span{{hs, he}, {s, e}}
			}
			return []ipv6Span{{s, e}}
		}
	}
	return nil
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

// trimZone ends a candidate before a percent-escape that the loose zone
// pattern swallowed ("1%26user%3Dbob"). A zone separator is "%" or "%25"; a
// zone that starts with two hex digits other than "25" is really an escape.
func trimZone(text string, start, end int) int {
	i := strings.IndexByte(text[start:end], '%')
	if i < 0 {
		return end
	}
	i += start
	from := i
	if i+3 <= end && isHexByte(text[i+1]) && isHexByte(text[i+2]) {
		if text[i+1] != '2' || text[i+2] != '5' {
			return i
		}
		from = i + 3 // "%25": an encoded zone separator
	} else {
		from = i + 1
	}
	for j := from; j+3 <= end; j++ {
		if text[j] == '%' && isHexByte(text[j+1]) && isHexByte(text[j+2]) {
			return j
		}
	}
	return end
}

// matchIPv6At checks text[start:end] for one address starting at (or just
// after a separator at) start. sep means the caller already knows a separator
// precedes start.
func matchIPv6At(text string, start, end int, sep bool) (int, int, ipv6Verdict) {
	// A JSON \b or \f escape (Go's encoder emits both) glues a hex letter to
	// the front of the candidate; the escape is a separator.
	if !sep && isJSONEscape(text, start) {
		start++
		sep = true
	}
	// The zone pattern swallows a URL-encoded "]" (%5D); keep it out of the match.
	if end-start > 3 && strings.EqualFold(text[end-3:end], "%5D") {
		end -= 3
	}
	end = trimZone(text, start, end)
	// A single leading colon is a separator ("addr:2001:db8::1", "addr:::1"),
	// not part of the address; "::" may start one.
	if c := text[start:end]; strings.HasPrefix(c, ":") && (!strings.HasPrefix(c, "::") || strings.HasPrefix(c, ":::")) {
		start++
	}
	// A trailing full stop ends a sentence; an address never ends with ".".
	for end > start && text[end-1] == '.' {
		end--
	}
	if !sep {
		var ok bool
		if start, ok = leftBoundary(text, start, end); !ok {
			return 0, 0, ipv6None
		}
	}
	if isWordByte(text, end) {
		return 0, 0, ipv6None
	}
	addr, ok := parseIPv6(text[start:end])
	if !ok && strings.HasSuffix(text[start:end], ":") && !strings.HasSuffix(text[start:end], "::") {
		// "2001:db8::1: connection reset" — drop the separator colon.
		end--
		addr, ok = parseIPv6(text[start:end])
	}
	if !ok {
		// Unbracketed "addr:port", as Java's InetSocketAddress prints it
		// ("2001:db8:0:0:0:0:0:1:443"), or "addr.port" as tcpdump does
		// ("2001:db8::1.443"): drop a trailing decimal port.
		if i := strings.LastIndexAny(text[start:end], ":."); i > 0 && isPort(text[start+i+1:end]) {
			if a, ok2 := parseIPv6(text[start : start+i]); ok2 {
				addr, ok, end = a, true, start+i
			}
		}
	}
	if !ok {
		return 0, 0, ipv6None
	}
	v := classifyIPv6(addr)
	if v == ipv6None {
		return 0, 0, ipv6None
	}
	return start, end, v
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

// nat64Prefix is the well-known NAT64 prefix 64:ff9b::/96.
var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

// globalUnicast is 2000::/3, the only IPv6 space allocated to clients.
var globalUnicast = netip.MustParsePrefix("2000::/3")

// classifyIPv6 decides what to do with a parsed address: redact routable client
// space, keep infrastructure addresses (like private IPv4), and ignore the rest.
func classifyIPv6(addr netip.Addr) ipv6Verdict {
	addr = addr.WithZone("")
	switch {
	case addr.Is4In6():
		return classifyEmbeddedV4(addr.Unmap())
	case nat64Prefix.Contains(addr):
		b := addr.As16()
		return classifyEmbeddedV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	case globalUnicast.Contains(addr):
		return ipv6Redact
	case addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast():
		return ipv6Keep
	}
	return ipv6None
}

func classifyEmbeddedV4(v4 netip.Addr) ipv6Verdict {
	if isPrivateIP(v4.String()) {
		return ipv6Keep
	}
	return ipv6Redact
}

func isWordByte(text string, i int) bool {
	if i < 0 || i >= len(text) {
		return false
	}
	c := text[i]
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isJSONEscape reports whether text[i] is the letter of a \n, \r, \t, \b or
// \f escape: an odd run of backslashes precedes it ("\\n" is a literal
// backslash followed by n).
func isJSONEscape(text string, i int) bool {
	if i < 1 || i >= len(text) {
		return false
	}
	switch text[i] {
	case 'n', 'r', 't', 'b', 'f':
	default:
		return false
	}
	n := 0
	for j := i - 1; j >= 0 && text[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// isPort reports 1-5 decimal digits.
func isPort(s string) bool {
	if len(s) == 0 || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ipv4Candidate finds dotted quads. Boundaries are checked in code rather than
// with \b because redaction runs on JSON-encoded text, where an escape such as
// \n or \u003e glues a word character to the address and defeats \b.
var ipv4Candidate = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)

// redactIPv4 replaces public IPv4 addresses with [REDACTED_IP]. Octets must be
// 0-255 without leading zeros (netip), and the address must not be part of a
// longer word or number, so version strings like 1.22.3 and IDs stay intact.
func redactIPv4(text string) string {
	var b strings.Builder
	last := 0
	for pos := 0; pos < len(text); {
		loc := ipv4Candidate.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		cs, end := pos+loc[0], pos+loc[1]
		// If the candidate is not an address ("x1.203.0.113.5" is glued to a
		// word, "999.203.0.113.5" has a bad octet), one may still start
		// after its first dot.
		pos = cs + strings.IndexByte(text[cs:end], '.') + 1
		start, ok := leftBoundary(text, cs, end)
		if !ok || isWordByte(text, end) {
			continue
		}
		addr, err := netip.ParseAddr(text[start:end])
		if err != nil && start != cs && text[cs-1] == '%' {
			// "50%25.0.113.5": the "%" was literal, not a percent-escape.
			start = cs
			addr, err = netip.ParseAddr(text[start:end])
		}
		if err != nil || !addr.Is4() {
			continue
		}
		pos = end
		if isPrivateIP(addr.String()) {
			continue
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

// leftBoundary checks that an address candidate starting at text[start] is not
// the tail of a longer word. Redaction runs on JSON-encoded tool results, and
// logged URLs are often percent-encoded, so these count as separators even
// though they end in word characters: a \n, \r, \t, \b or \f escape, a
// \uXXXX escape and a %XX escape ("ip%3D203.0.113.5"). The last two may
// overlap the start of the candidate, since their hex digits look like
// address characters. It returns the start of the address proper.
func leftBoundary(text string, start, end int) (int, bool) {
	for p := start - 6; p <= start-2; p++ {
		if p < 0 || p+6 > end || text[p] != '\\' || text[p+1] != 'u' || !isHex4(text[p+2:p+6]) {
			continue
		}
		return max(start, p+6), true
	}
	for p := start - 3; p <= start-1; p++ {
		if p < 0 || p+3 >= end || text[p] != '%' || !isHexByte(text[p+1]) || !isHexByte(text[p+2]) {
			continue
		}
		return max(start, p+3), true
	}
	return start, !isWordByte(text, start-1) || isJSONEscape(text, start-1)
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isHex4(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return len(s) == 4
}

// ipv6EncodedCandidate finds address-like runs with at least one URL-encoded
// colon ("2001%3Adb8%3A%3A1"), as in query strings and encoded log fields.
// A doubled escape ("%253A", an address encoded twice) counts too.
var ipv6EncodedCandidate = regexp.MustCompile(`[0-9A-Fa-f.:]*(?:%(?:25)?3[Aa][0-9A-Fa-f.:]*)+`)

var colonDecoder = strings.NewReplacer("%253A", ":", "%253a", ":", "%3A", ":", "%3a", ":")

// encodedContext is how far left of a candidate leftBoundary looks.
const encodedContext = 6

// redactIPv6Encoded redacts public IPv6 addresses whose colons are
// URL-encoded as %3A. Each candidate is decoded together with the few bytes
// around it and handed to matchIPv6, so the rules are those of plain IPv6.
func redactIPv6Encoded(text string) string {
	if !strings.Contains(text, "%3A") && !strings.Contains(text, "%3a") &&
		!strings.Contains(text, "%253A") && !strings.Contains(text, "%253a") {
		return text
	}
	var b strings.Builder
	last := 0
	for _, loc := range ipv6EncodedCandidate.FindAllStringIndex(text, -1) {
		enc := text[loc[0]:loc[1]]
		// Left context for the boundary checks, extended over a run of
		// backslashes so escape parity is judged on the whole run.
		ctx := max(loc[0]-encodedContext, 0)
		for ctx > 0 && text[ctx-1] == '\\' {
			ctx--
		}
		pre := loc[0] - ctx
		dec := colonDecoder.Replace(enc)
		for _, sp := range matchIPv6(text[ctx:loc[0]]+dec+text[loc[1]:min(loc[1]+1, len(text))], pre, pre+len(dec)) {
			start, end := loc[0]+encodedOffset(enc, sp.start-pre), loc[0]+encodedOffset(enc, sp.end-pre)
			b.WriteString(text[last:start])
			b.WriteString("[REDACTED_IP]")
			last = end
		}
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// encodedOffset maps an offset in the %3A-decoded form of enc back to enc.
func encodedOffset(enc string, decoded int) int {
	i := 0
	for ; decoded > 0 && i < len(enc); decoded-- {
		if n := encodedColonLen(enc[i:]); n > 0 {
			i += n
		} else {
			i++
		}
	}
	return i
}

// encodedColonLen is the length of the encoded colon ("%3A" or "%253A", either
// case) at the start of s, or 0.
func encodedColonLen(s string) int {
	if len(s) >= 5 && s[0] == '%' && s[1] == '2' && s[2] == '5' && s[3] == '3' && (s[4] == 'A' || s[4] == 'a') {
		return 5
	}
	if len(s) >= 3 && s[0] == '%' && s[1] == '3' && (s[2] == 'A' || s[2] == 'a') {
		return 3
	}
	return 0
}
