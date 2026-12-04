package safety

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPIIFilter_Email(t *testing.T) {
	f := NewPIIFilter()
	result := f.Redact("user john@example.com logged in")
	if strings.Contains(result, "john@example.com") {
		t.Error("email was not redacted")
	}
	if !strings.Contains(result, "[REDACTED_EMAIL]") {
		t.Error("expected [REDACTED_EMAIL] marker")
	}
}

func TestPIIFilter_SSN(t *testing.T) {
	f := NewPIIFilter()
	result := f.Redact("ssn: 123-45-6789")
	if strings.Contains(result, "123-45-6789") {
		t.Error("SSN was not redacted")
	}
}

func TestPIIFilter_CreditCard(t *testing.T) {
	f := NewPIIFilter()
	result := f.Redact("card: 4111-1111-1111-1111")
	if strings.Contains(result, "4111") {
		t.Error("credit card was not redacted")
	}
}

func TestPIIFilter_IPv4_Public(t *testing.T) {
	f := NewPIIFilter()
	result := f.Redact("connected from 203.0.113.5")
	if strings.Contains(result, "203.0.113.5") {
		t.Error("public IP was not redacted")
	}
	if !strings.Contains(result, "[REDACTED_IP]") {
		t.Error("expected [REDACTED_IP] marker")
	}
}

func TestPIIFilter_IPv4_PrivatePreserved(t *testing.T) {
	f := NewPIIFilter()
	// Private IPs are infrastructure data, not customer PII — should be preserved
	privates := []struct {
		input string
		ip    string
	}{
		{"connection refused from 10.0.1.5:5432", "10.0.1.5"},
		{"connected to 192.168.1.100", "192.168.1.100"},
		{"upstream 172.16.0.50:8080", "172.16.0.50"},
		{"localhost 127.0.0.1", "127.0.0.1"},
	}
	for _, tc := range privates {
		result := f.Redact(tc.input)
		if !strings.Contains(result, tc.ip) {
			t.Errorf("private IP %s should be preserved, but was redacted in %q", tc.ip, result)
		}
	}
}

func TestPIIFilter_IPv4_NoFalsePositiveOnVersions(t *testing.T) {
	f := NewPIIFilter()
	// Version strings with valid octets should still match as IPs.
	// But strings like "go1.22.3.abc" should not since they aren't IPs.
	result := f.Redact("running version 1.22.3 of the app")
	// "1.22.3" is not 4 octets — should NOT be redacted
	if strings.Contains(result, "[REDACTED_IP]") {
		t.Error("version string 1.22.3 should not be treated as IP")
	}
}

func TestPIIFilter_JWT(t *testing.T) {
	f := NewPIIFilter()
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123"
	result := f.Redact("token: " + jwt)
	if strings.Contains(result, "eyJ") {
		t.Error("JWT was not redacted")
	}
}

func TestPIIFilter_BearerToken(t *testing.T) {
	f := NewPIIFilter()
	result := f.Redact("Authorization: Bearer sk-abc123xyz")
	if strings.Contains(result, "sk-abc123xyz") {
		t.Error("bearer token was not redacted")
	}
}

func TestPIIFilter_RedactWithCount(t *testing.T) {
	f := NewPIIFilter()
	text := "user john@example.com from 203.0.113.5"
	result, count := f.RedactWithCount(text)
	if count != 2 {
		t.Errorf("expected 2 pattern types, got %d", count)
	}
	if strings.Contains(result, "john@example.com") || strings.Contains(result, "203.0.113.5") {
		t.Error("PII was not redacted")
	}
}

func TestPIIFilter_RedactWithCount_PrivateIPNotCounted(t *testing.T) {
	f := NewPIIFilter()
	text := "user john@example.com from 10.0.0.1"
	result, count := f.RedactWithCount(text)
	// Only email should be redacted — private IP is preserved
	if count != 1 {
		t.Errorf("expected 1 pattern type (email only), got %d", count)
	}
	if strings.Contains(result, "john@example.com") {
		t.Error("email was not redacted")
	}
	if !strings.Contains(result, "10.0.0.1") {
		t.Error("private IP should be preserved")
	}
}

func TestPIIFilter_NoFalsePositive(t *testing.T) {
	f := NewPIIFilter()
	clean := "service payments returned 200 in 45ms"
	result := f.Redact(clean)
	if result != clean {
		t.Errorf("clean text was modified: %q → %q", clean, result)
	}
}

func TestLuhnValid(t *testing.T) {
	valid := []string{
		"4111111111111111",    // Visa test card
		"4111-1111-1111-1111", // with dashes
		"4111 1111 1111 1111", // with spaces
		"5500000000000004",    // Mastercard test
		"378282246310005",     // Amex test (15 digits)
		"6011111111111117",    // Discover test
	}
	for _, cc := range valid {
		if !luhnValid(cc) {
			t.Errorf("luhnValid(%q) = false, want true (valid card number)", cc)
		}
	}

	invalid := []string{
		"1234567890123456", // random 16 digits — fails Luhn
		"0000000000000000", // all zeros — passes Luhn but caught by length
		"9999999999999999", // random — fails Luhn
		"1111111111111111", // fails Luhn
		"abc",              // not numeric — too short
		"",                 // empty
	}
	for _, id := range invalid {
		// We only care that random 16-digit IDs fail;
		// all-zeros passes Luhn (sum=0, 0%10==0) but that's fine —
		// no real trace ID is all zeros.
		if id == "0000000000000000" {
			continue // 0000... passes Luhn, which is fine
		}
		if luhnValid(id) {
			t.Errorf("luhnValid(%q) = true, want false (not a real card)", id)
		}
	}
}

func TestPIIFilter_CreditCard_RealCardsRedacted(t *testing.T) {
	f := NewPIIFilter()
	// Standard test card numbers that pass Luhn — must be redacted
	cards := []string{
		"card: 4111-1111-1111-1111",
		"cc 4111111111111111",
		"payment with 5500000000000004",
		"card 6011111111111117",
	}
	for _, input := range cards {
		result := f.Redact(input)
		if !strings.Contains(result, "[REDACTED_CC]") {
			t.Errorf("real credit card not redacted in %q → %q", input, result)
		}
	}
}

func TestPIIFilter_CreditCard_TraceIDsPreserved(t *testing.T) {
	f := NewPIIFilter()
	// 16-digit trace/transaction IDs that fail Luhn — must be preserved
	// for incident investigation. These are the kinds of IDs engineers
	// paste at 3am when tracing a request through the system.
	traceIDs := []struct {
		input string
		id    string
	}{
		{"trace_id: 1234567890123456", "1234567890123456"},
		{"transaction 9876543210987654", "9876543210987654"},
		{"kafka key 1111111111111111", "1111111111111111"},
	}
	for _, tc := range traceIDs {
		result := f.Redact(tc.input)
		if !strings.Contains(result, tc.id) {
			t.Errorf("trace ID %s should be preserved (fails Luhn), but was redacted in %q → %q",
				tc.id, tc.input, result)
		}
	}
}

func TestPIIFilter_CreditCard_AmexRedacted(t *testing.T) {
	f := NewPIIFilter()
	// Amex test card numbers (15 digits, 4-6-5 grouping) that pass Luhn
	cards := []string{
		"card: 3782-822463-10005", // Amex with dashes
		"cc 378282246310005",      // Amex flat
		"amex 3714-496353-98431",  // Another Amex test number
		"card 3714 496353 98431",  // Amex with spaces
	}
	for _, input := range cards {
		result := f.Redact(input)
		if !strings.Contains(result, "[REDACTED_CC]") {
			t.Errorf("Amex card not redacted in %q → %q", input, result)
		}
	}
}

func TestPIIFilter_CreditCard_15DigitTraceIDsPreserved(t *testing.T) {
	f := NewPIIFilter()
	// 15-digit trace IDs that fail Luhn — must be preserved
	traceIDs := []struct {
		input string
		id    string
	}{
		{"trace_id: 1234-567890-12345", "1234-567890-12345"},
		{"transaction 123456789012345", "123456789012345"},
	}
	for _, tc := range traceIDs {
		result := f.Redact(tc.input)
		if !strings.Contains(result, tc.id) {
			t.Errorf("15-digit trace ID %s should be preserved (fails Luhn), but was redacted in %q → %q",
				tc.id, tc.input, result)
		}
	}
}

func TestPIIFilter_WithoutKeepsOtherPatterns(t *testing.T) {
	f := NewPIIFilter().Without("ipv4")
	result := f.Redact("client 8.8.8.8 user john@example.com")
	if !strings.Contains(result, "8.8.8.8") {
		t.Errorf("expected public IP kept, got %q", result)
	}
	if strings.Contains(result, "john@example.com") {
		t.Errorf("expected email redacted, got %q", result)
	}
	if !strings.Contains(NewPIIFilter().Redact("8.8.8.8"), "[REDACTED_IP]") {
		t.Error("Without must not modify the original filter")
	}
}

func TestPIIFilter_IPv6(t *testing.T) {
	f := NewPIIFilter()
	cases := []struct {
		name, in, want string
	}{
		// Public addresses: redacted.
		{"compressed", "client_ip=2001:db8::1 login failed", "client_ip=[REDACTED_IP] login failed"},
		{"full", "from 2001:0db8:0000:0000:0000:ff00:0042:8329", "from [REDACTED_IP]"},
		{"uncompressed short groups", "from 2001:db8:0:0:0:0:2:1", "from [REDACTED_IP]"},
		{"uppercase", "from 2001:DB8::ABCD", "from [REDACTED_IP]"},
		{"ipv4-mapped", "remote ::ffff:192.0.2.10 closed", "remote [REDACTED_IP] closed"},
		{"bracketed with port", "dial [2001:db8::5]:443 ok", "dial [REDACTED_IP]:443 ok"},
		{"url", "GET http://[2001:db8::5]:8080/health", "GET http://[REDACTED_IP]:8080/health"},
		{"zone id", "peer 2001:db8::7%eth0 up", "peer [REDACTED_IP] up"},
		{"bracketed zone", "dial [2001:db8::7%25en0]:80", "dial [REDACTED_IP]:80"},
		{"json field", `{"client_ip":"2001:db8:1::42"}`, `{"client_ip":"[REDACTED_IP]"}`},
		{"logfmt key colon", "addr:2001:db8::9 refused", "addr:[REDACTED_IP] refused"},
		{"sentence end", "blocked 2001:db8::9.", "blocked [REDACTED_IP]."},
		{"trailing colon", "2001:db8::9: connection reset", "[REDACTED_IP]: connection reset"},
		{"json escaped newline", `line1\n2001:db8::9 next`, `line1\n[REDACTED_IP] next`},
		{"json unicode escape", `client\u003e2001:db8::9`, `client\u003e[REDACTED_IP]`},
		{"json unicode escape sharing hex", `a\u00262001:db8::9`, `a\u0026[REDACTED_IP]`},
		{"url-encoded brackets", "ip=%5B2001:db8::1%5D:443", "ip=%5B[REDACTED_IP]%5D:443"},
		{"url-encoded brackets lowercase", "ip=%5b2001:db8::1%5d", "ip=%5b[REDACTED_IP]%5d"},
		{"url-encoded brackets zone", "%5B2001:db8::1%25en0%5D", "%5B[REDACTED_IP]%5D"},
		{"url-encoded colons", "GET /block?ip=2001%3Adb8%3A%3A1&x=1", "GET /block?ip=[REDACTED_IP]&x=1"},
		{"url-encoded colons lowercase", "ip=2001%3adb8%3a%3a1", "ip=[REDACTED_IP]"},
		{"url-encoded colons full", "2001%3A0db8%3A85a3%3A0000%3A0000%3A8a2e%3A0370%3A7334", "[REDACTED_IP]"},
		{"url-encoded colons and brackets", "u=%5B2001%3Adb8%3A%3A1%5D%3A443", "u=%5B[REDACTED_IP]%5D%3A443"},
		{"url-encoded key colon", "addr%3A2001%3Adb8%3A%3A9 x", "addr%3A[REDACTED_IP] x"},
		{"url-encoded trailing colon", "2001%3Adb8%3A%3A9%3A x", "[REDACTED_IP]%3A x"},
		{"url-encoded loopback kept", "ip=%3A%3A1", "ip=%3A%3A1"},
		{"url-encoded ula kept", "ip=fd00%3A10%3A%3A5", "ip=fd00%3A10%3A%3A5"},
		{"url-encoded time kept", "t=12%3A34%3A56", "t=12%3A34%3A56"},
		{"url-encoded short", "%3A%3A", "%3A%3A"},
		{"java addr:port", "/2001:db8:0:0:0:0:0:1:443 closed", "/[REDACTED_IP]:443 closed"},
		{"full form with port", "2001:0db8:85a3:0000:0000:8a2e:0370:7334:8080", "[REDACTED_IP]:8080"},
		{"nat64 embedded ipv4", "64:ff9b::192.0.2.1", "[REDACTED_IP]"},
		{"two addresses", "2001:db8::1 -> 2001:db8::2", "[REDACTED_IP] -> [REDACTED_IP]"},
		// A key ending in hex letters is glued to the address by its colon.
		{"key ending in hex", "src:2001:db8::1 x", "src:[REDACTED_IP] x"},
		{"xff v6 then public v4", "xff=2409:4081:9e8a:b2c1:1234:5678:9abc:a64c, 172.70.240.78", "xff=[REDACTED_IP], [REDACTED_IP]"},
		{"xff public v4 then v6", "xff=203.0.113.5, 2001:db8::1", "xff=[REDACTED_IP], [REDACTED_IP]"},
		{"xff v6 then private v4", "xff=2001:db8::1, 10.0.0.5", "xff=[REDACTED_IP], 10.0.0.5"},
		{"xff json", `{"x_forwarded_for":"2001:db8::1, 203.0.113.5, 10.0.0.5"}`, `{"x_forwarded_for":"[REDACTED_IP], [REDACTED_IP], 10.0.0.5"}`},
		{"key ending in hex, long", "remote:2001:db8::1 forwarded:2001:db8::2", "remote:[REDACTED_IP] forwarded:[REDACTED_IP]"},
		{"all-hex key, full form", "added:2001:db8:0:0:0:0:0:1", "added:[REDACTED_IP]"},
		{"url-encoded key ending in hex", "src%3A2001%3Adb8%3A%3A1", "src%3A[REDACTED_IP]"},
		{"key colon before ::", "peer:::ffff:192.0.2.10 x", "peer:[REDACTED_IP] x"},
		{"tcpdump addr.port", "IP6 2001:db8::1.443 > 2001:db8::2.51234: Flags", "IP6 [REDACTED_IP].443 > [REDACTED_IP].51234: Flags"},
		// Percent-escapes end in hex digits but are separators.
		{"after %3D", "u=%3Fip%3D2001:db8::1", "u=%3Fip%3D[REDACTED_IP]"},
		{"after %3D, encoded colons", "u=%3Fip%3D2001%3Adb8%3A%3A1%26x%3D1", "u=%3Fip%3D[REDACTED_IP]%26x%3D1"},
		{"after %20, encoded colons", "from%202001%3Adb8%3A%3A1", "from%20[REDACTED_IP]"},
		{"url-encoded json", "%22ip%22%3A%222001%3Adb8%3A%3A1%22", "%22ip%22%3A%22[REDACTED_IP]%22"},
		{"mixed plain and encoded colons", "ip=2001%3Adb8::1", "ip=[REDACTED_IP]"},
		{"encoded after \\u003c", `\u003c2001%3Adb8%3A%3A1\u003e`, `\u003c[REDACTED_IP]\u003e`},
		{"encoded after \\b", `x\b2001%3Adb8%3A%3A1`, `x\b[REDACTED_IP]`},

		// Infrastructure addresses: kept, like private IPv4.
		{"loopback", "listening on [::1]:8080", "listening on [::1]:8080"},
		{"unspecified", "listening on [::]:8080", "listening on [::]:8080"},
		{"unique local", "upstream fd00:10::5 ok", "upstream fd00:10::5 ok"},
		{"link local", "nd fe80::1%eth0", "nd fe80::1%eth0"},
		{"mapped private ipv4", "lb ::ffff:10.0.0.5", "lb ::ffff:10.0.0.5"},
		// A kept address is never re-split into "label:" plus a public tail.
		{"unique local, many groups", "upstream fd00:10:2:3::5 ok", "upstream fd00:10:2:3::5 ok"},
		{"unique local after hex key", "src:fd00:10:2:3::5", "src:fd00:10:2:3::5"},
		{"unique local with port", "fd00:1:2:3:4:5:6:7:8080", "fd00:1:2:3:4:5:6:7:8080"},
		{"url-encoded ula after key", "src%3Afd00%3A10%3A%3A5", "src%3Afd00%3A10%3A%3A5"},

		// Not addresses: untouched.
		{"clock time", "at 12:34:56 retry", "at 12:34:56 retry"},
		{"clock time millis", "at 12:34:56.789 retry", "at 12:34:56.789 retry"},
		{"rfc3339", "ts=2026-12-01T15:10:09Z", "ts=2026-12-01T15:10:09Z"},
		{"mac", "hw 00:1a:2b:3c:4d:5e", "hw 00:1a:2b:3c:4d:5e"},
		{"eui-64", "hw 00:1a:2b:ff:fe:3c:4d:5e", "hw 00:1a:2b:ff:fe:3c:4d:5e"},
		{"go file line", "logger.go:47 main.go:123 +0x1a5", "logger.go:47 main.go:123 +0x1a5"},
		{"cpp scope", "std::string a::b", "std::string a::b"},
		{"hex word scope", "cafe::babe", "cafe::babe"},
		{"uuid", "id 123e4567-e89b-12d3-a456-426614174000", "id 123e4567-e89b-12d3-a456-426614174000"},
		{"sha256", "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
		{"cert fingerprint", "fp AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89", "fp AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"},
		{"host port", "localhost:8080 and 8080:80", "localhost:8080 and 8080:80"},
		{"ratio", "1:2:3 split", "1:2:3 split"},
		{"long fingerprint", "fp AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01", "fp AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01"},
		{"hex key and clock", "feed:12:34:56", "feed:12:34:56"},
		{"url-encoded clock after key", "time%3D10%3A20%3A30", "time%3D10%3A20%3A30"},
		{"decimal 8.421", "value 8.421 ms", "value 8.421 ms"},
		{"decimal 0.123", "ratio 0.123", "ratio 0.123"},
		{"mm:ss.ms latency", "latency 12:34.567 total", "latency 12:34.567 total"},
		{"decimal after colon", "p99:8.421 p50:0.123", "p99:8.421 p50:0.123"},
		{"go duration", "took 1h2m3.5s", "took 1h2m3.5s"},

		// Wildcard listen addresses and loopback with a port are not client IPs.
		{"wildcard listen", "listening on :::8080", "listening on :::8080"},
		{"netstat wildcard", "tcp6 0 0 :::9090 :::* LISTEN", "tcp6 0 0 :::9090 :::* LISTEN"},
		{"star wildcard", "bind *:::443", "bind *:::443"},
		{"java loopback port", "peer /0:0:0:0:0:0:0:1:8080", "peer /0:0:0:0:0:0:0:1:8080"},
		// Short tokens with "::" are not addresses; only 2000::/3 is redacted.
		{"sql cast", "SELECT 5::dec", "SELECT 5::dec"},
		{"ratio double colon", "ratio 10::20", "ratio 10::20"},
		{"kv double colon", "id=1234::5678", "id=1234::5678"},
		{"hash prefix", "hash=ab12::", "hash=ab12::"},
		{"hash pair", "e3b0::c442", "e3b0::c442"},
		{"db one", "db::1", "db::1"},
		{"multicast", "joined ff02::1", "joined ff02::1"},
		{"nat64 private v4 kept", "64:ff9b::10.0.0.1", "64:ff9b::10.0.0.1"},
		// A percent-escape after the address is not a zone.
		{"escape after address", "ip=2a02:c7f::1%26user%3Dbob", "ip=[REDACTED_IP]%26user%3Dbob"},
		{"space escape after address", "ip=2a02:c7f::1%20next-word here", "ip=[REDACTED_IP]%20next-word here"},
		{"encoded zone then escape", "ip=2a02:c7f::1%25en0%26x", "ip=[REDACTED_IP]%26x"},
		// Two addresses joined by one colon.
		{"joined addresses", "2a02:c7f::1:2a02:c7f::2", "[REDACTED_IP]:[REDACTED_IP]"},
		// Addresses glued to a word.
		{"glued underscore", "user_2a02:c7f::1", "user_[REDACTED_IP]"},
		{"glued 0x", "0x2a02:c7f::1", "0x[REDACTED_IP]"},
		{"glued literal backslash n", `a\\n2a02:c7f::1`, `a\\n[REDACTED_IP]`},
		{"glued hex word", "abc2a02:c7f::1", "abc[REDACTED_IP]"},
		// Doubly encoded colons.
		{"double-encoded colons", "ip=2a02%253Ac7f%253A%253A1", "ip=[REDACTED_IP]"},
		{"double-encoded colons lowercase", "ip=2a02%253ac7f%253a%253a1&x", "ip=[REDACTED_IP]&x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.Redact(tc.in); got != tc.want {
				t.Errorf("Redact(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestPIIFilter_IPv6_CountedOnce(t *testing.T) {
	_, count := NewPIIFilter().RedactWithCount("from 2001:db8::1 and ::ffff:192.0.2.1")
	if count != 1 {
		t.Errorf("expected 1 pattern type (ipv6), got %d", count)
	}
}

func TestPIIFilter_WithoutIPv6(t *testing.T) {
	in := "client 2001:db8::1"
	if got := NewPIIFilter().Without("ipv4", "ipv6").Redact(in); got != in {
		t.Errorf("Without(ipv4, ipv6) should keep IPv6, got %q", got)
	}
}

// Redaction runs on JSON-encoded tool results, so escapes like \n and \t sit
// directly against the address and must count as separators.
func TestPIIFilter_IPBoundaries(t *testing.T) {
	f := NewPIIFilter()
	cases := []struct {
		name, in, want string
	}{
		{"ipv4 after \\n", `line1\n203.0.113.5 next`, `line1\n[REDACTED_IP] next`},
		{"ipv4 after \\t", `ip\t192.0.2.7`, `ip\t[REDACTED_IP]`},
		{"ipv4 after \\r", `x\r192.0.2.7`, `x\r[REDACTED_IP]`},
		{"ipv4 after quote", `"client_ip":"192.0.2.7"`, `"client_ip":"[REDACTED_IP]"`},
		{"ipv4 after equals", `client_ip=192.0.2.7`, `client_ip=[REDACTED_IP]`},
		{"ipv4 after \\u003e", `client\u003e192.0.2.7`, `client\u003e[REDACTED_IP]`},
		{"ipv4 after \\u0026 sharing a digit", `a\u00261.1.1.1`, `a\u0026[REDACTED_IP]`},
		{"ipv6 after \\t", `ip\t2001:db8::9`, `ip\t[REDACTED_IP]`},
		{"ipv6 after quote", `"client_ip":"2001:db8::9"`, `"client_ip":"[REDACTED_IP]"`},
		{"ipv6 after equals", `client_ip=2001:db8::9`, `client_ip=[REDACTED_IP]`},
		// Go 1.22+ encoding/json writes \b and \f; both letters are hex digits.
		{"ipv4 after \\f", `x\f203.0.113.5`, `x\f[REDACTED_IP]`},
		{"ipv4 after \\b", `x\b203.0.113.5`, `x\b[REDACTED_IP]`},
		{"ipv6 after \\f", `x\f2001:db8::9`, `x\f[REDACTED_IP]`},
		{"ipv6 after \\b", `x\b2001:db8::9`, `x\b[REDACTED_IP]`},
		{"link local after escaped backslash", `x\\fe80::1`, `x\\fe80::1`},
		// A candidate glued to a word must not hide an address after its first dot.
		{"ipv4 after dotted word", `x1.203.0.113.5`, `x1.[REDACTED_IP]`},
		{"ipv4 after long number", `9999.192.0.2.1`, `9999.[REDACTED_IP]`},
		// main redacted these: a bad first octet must not hide the address.
		{"ipv4 after octet over 255", `999.203.0.113.5`, `999.[REDACTED_IP]`},
		{"ipv4 after 256", `256.8.8.8.8`, `256.[REDACTED_IP]`},
		// Percent-escapes end in hex digits but are separators.
		{"ipv4 after %3D", `u=%3Fip%3D203.0.113.5%26x`, `u=%3Fip%3D[REDACTED_IP]%26x`},
		{"ipv4 after %22", `%22203.0.113.5%22`, `%22[REDACTED_IP]%22`},
		{"ipv4 after %20", `from%208.8.8.8`, `from%20[REDACTED_IP]`},
		{"ipv4 in encoded url", `https%3A%2F%2F203.0.113.5%3A8443`, `https%3A%2F%2F[REDACTED_IP]%3A8443`},
		{"ipv4 after literal percent", `50%50.8.8.8`, `50%[REDACTED_IP]`},
		{"private ipv4 after %20", `%2010.0.0.1 %20192.168.1.1`, `%2010.0.0.1 %20192.168.1.1`},

		// Still kept / still not addresses.
		{"private ipv4 after \\n", `x\n10.0.0.5`, `x\n10.0.0.5`},
		{"ipv4 glued to word", `abc192.0.2.7`, `abc192.0.2.7`},
		{"ipv4 glued to digits", `1234.0.2.7`, `1234.0.2.7`},
		{"ipv4 followed by word", `192.0.2.7abc`, `192.0.2.7abc`},
		{"ipv4 leading zero octet", `192.0.2.07`, `192.0.2.07`},
		{"ipv4 octet over 255", `192.0.2.256`, `192.0.2.256`},
		{"literal backslash-n word", `\\nope 192.0.2.7`, `\\nope [REDACTED_IP]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := f.Redact(tc.in); got != tc.want {
				t.Errorf("Redact(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// A multi-line gateway log line as it appears inside a JSON tool result.
func TestPIIFilter_JSONEscapedLogLine(t *testing.T) {
	line := "level=warn msg=\"login failed\"\f192.0.2.6\b2001:db8::6\n\tclient_ip=192.0.2.7\n\tclient_ip6=2001:db8::7\n\tlb=10.0.3.4 <-192.0.2.8\n192.0.2.9 via proxy"
	data, err := json.Marshal(map[string]string{"line": line})
	if err != nil {
		t.Fatal(err)
	}
	got := NewPIIFilter().Redact(string(data))
	for _, ip := range []string{"192.0.2.6", "2001:db8::6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "2001:db8::7"} {
		if strings.Contains(got, ip) {
			t.Errorf("public IP %s not redacted in %s", ip, got)
		}
	}
	if !strings.Contains(got, "10.0.3.4") {
		t.Errorf("private IP should be kept in %s", got)
	}
	if !json.Valid([]byte(got)) {
		t.Errorf("redacted result is not valid JSON: %s", got)
	}
}
