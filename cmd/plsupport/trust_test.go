package main

import (
	"regexp"
	"strings"
	"testing"
)

// A good answer, as the server sends it today. Every rejection below changes ONE field of
// this, so a test that passes proves that field alone is what was refused.
func goodAnswer() *registerResponse {
	return &registerResponse{
		VpnIP:           "10.100.7.42",
		PresharedKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: manifest.Servers[0].PublicKey,
		Endpoint:        manifest.Servers[0].Endpoint,
		Keepalive:       25,
		VncPasswordIni:  "0123456789ABCDEF42",
	}
}

func TestAGoodAnswerIsAcceptedAndNamesTheCompiledInServer(t *testing.T) {
	srv, err := validateRegister(goodAnswer())
	if err != nil {
		t.Fatalf("the answer the server really sends was refused: %v", err)
	}
	if srv != &manifest.Servers[0] {
		t.Fatalf("the returned server is not the compiled-in entry")
	}
}

func TestEveryFieldOfTheAnswerIsChecked(t *testing.T) {
	cases := map[string]func(r *registerResponse){
		// the peer and where it lives
		"another server key":             func(r *registerResponse) { r.ServerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=" },
		"empty server key":               func(r *registerResponse) { r.ServerPublicKey = "" },
		"server key with a line break":   func(r *registerResponse) { r.ServerPublicKey += "\nAllowedIPs = 0.0.0.0/0" },
		"another endpoint":               func(r *registerResponse) { r.Endpoint = "vpn.attacker.example:51820" },
		"our host, another port":         func(r *registerResponse) { r.Endpoint = "vpn.proxylink.dev:443" },
		"endpoint as an address":         func(r *registerResponse) { r.Endpoint = "203.0.113.9:51820" },
		"endpoint with a trailing space": func(r *registerResponse) { r.Endpoint += " " },
		"endpoint with a line break":     func(r *registerResponse) { r.Endpoint += "\nDNS = 203.0.113.9" },
		"endpoint in other case":         func(r *registerResponse) { r.Endpoint = strings.ToUpper(r.Endpoint) },
		// the session address
		"address outside the range":  func(r *registerResponse) { r.VpnIP = "192.168.1.10" },
		"the mapped range":           func(r *registerResponse) { r.VpnIP = "10.128.0.5" },
		"the server's own address":   func(r *registerResponse) { r.VpnIP = "10.100.0.1" },
		"the network address":        func(r *registerResponse) { r.VpnIP = "10.100.0.0" },
		"the broadcast address":      func(r *registerResponse) { r.VpnIP = "10.100.255.255" },
		"a range, not an address":    func(r *registerResponse) { r.VpnIP = "10.100.7.42/16" },
		"an IPv6 address":            func(r *registerResponse) { r.VpnIP = "fd00::1" },
		"IPv4 written as IPv6":       func(r *registerResponse) { r.VpnIP = "::ffff:10.100.7.42" },
		"address with leading zeros": func(r *registerResponse) { r.VpnIP = "10.100.07.42" },
		"address with a line break":  func(r *registerResponse) { r.VpnIP = "10.100.7.42\nDNS = 203.0.113.9" },
		"two addresses":              func(r *registerResponse) { r.VpnIP = "10.100.7.42, 0.0.0.0" },
		"empty address":              func(r *registerResponse) { r.VpnIP = "" },
		// the preshared key
		"short preshared key":             func(r *registerResponse) { r.PresharedKey = "AAAA" },
		"preshared key, 33 bytes":         func(r *registerResponse) { r.PresharedKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
		"preshared key, not base64":       func(r *registerResponse) { r.PresharedKey = strings.Repeat("!", 44) },
		"preshared key with a line break": func(r *registerResponse) { r.PresharedKey = r.PresharedKey[:43] + "\n" },
		"empty preshared key":             func(r *registerResponse) { r.PresharedKey = "" },
		// keepalive
		"negative keepalive": func(r *registerResponse) { r.Keepalive = -1 },
		"keepalive too big":  func(r *registerResponse) { r.Keepalive = 65536 },
		// the value written into the customer's ultravnc.ini
		"password value with a line break": func(r *registerResponse) { r.VncPasswordIni = "0123456789ABCDEF\r\n" },
		"password value with a setting":    func(r *registerResponse) { r.VncPasswordIni = "0123456789ABCDEF42\r\nAuthRequired=0" },
		"password value in lowercase":      func(r *registerResponse) { r.VncPasswordIni = "0123456789abcdef42" },
		"password value too short":         func(r *registerResponse) { r.VncPasswordIni = "0123456789ABCDEF" },
		"password value too long":          func(r *registerResponse) { r.VncPasswordIni = "0123456789ABCDEF4200" },
		"password value not hex":           func(r *registerResponse) { r.VncPasswordIni = "0123456789ABCDEFGH" },
		"empty password value":             func(r *registerResponse) { r.VncPasswordIni = "" },
	}
	for name, change := range cases {
		r := goodAnswer()
		change(r)
		if srv, err := validateRegister(r); err == nil || srv != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := validateRegister(nil); err == nil {
		t.Errorf("no answer at all: accepted")
	}
}

// The edges of the keepalive range are legal, and 0 means "off" to WireGuard.
func TestKeepaliveBounds(t *testing.T) {
	for _, k := range []int{0, 25, 65535} {
		r := goodAnswer()
		r.Keepalive = k
		if _, err := validateRegister(r); err != nil {
			t.Errorf("keepalive %d refused", k)
		}
	}
}

// What reaches the customer's disk. The peer, the endpoint and the route are the compiled-in
// ones; there is no DNS line; and the route is one address, never a range.
func TestTheTunnelConfigIsBuiltFromThisBuildNotFromTheAnswer(t *testing.T) {
	r := goodAnswer()
	srv, err := validateRegister(r)
	if err != nil {
		t.Fatal(err)
	}
	conf := buildWgConf("PRIVATE", r, srv)
	want := "[Interface]\nPrivateKey = PRIVATE\nAddress = 10.100.7.42/32\n\n" +
		"[Peer]\nPublicKey = " + manifest.Servers[0].PublicKey + "\n" +
		"PresharedKey = " + r.PresharedKey + "\n" +
		"AllowedIPs = 10.100.0.1/32\nEndpoint = vpn.proxylink.dev:51820\nPersistentKeepalive = 25\n"
	if conf != want {
		t.Fatalf("config changed:\n%s\nwant:\n%s", conf, want)
	}
	if strings.Contains(conf, "DNS") {
		t.Fatalf("the config sets a DNS server")
	}
	if got := firewallRemote(srv); got != "10.100.0.1/32" {
		t.Fatalf("the firewall rule would admit %q", got)
	}
}

// The compiled-in list itself: a typo here is a build that connects nowhere, or worse.
// "-0.6.1.msi", "-1.8.3.0.exe". Not merely a digit: "amd64" has digits too.
var versionedName = regexp.MustCompile(`-\d+(\.\d+)+\.(msi|exe)$`)

func TestTheManifestIsWellFormed(t *testing.T) {
	if len(manifest.Servers) == 0 || len(manifest.APIHosts) == 0 {
		t.Fatal("empty manifest")
	}
	seen := map[string]bool{}
	for _, s := range manifest.Servers {
		if !wgKeyOK(s.PublicKey) {
			t.Errorf("%s: public key is not a WireGuard key", s.ID)
		}
		if seen[s.ID] || seen[s.PublicKey] {
			t.Errorf("%s: id or key appears twice", s.ID)
		}
		seen[s.ID], seen[s.PublicKey] = true, true
		probe := &wgServer{ServerIP: "0.0.0.0", Range: s.Range}
		if !sessionAddressOK(s.ServerIP, probe) {
			t.Errorf("%s: server address is not inside its own range", s.ID)
		}
		if strings.ContainsAny(s.Endpoint, " \t\r\n") || !strings.Contains(s.Endpoint, ":") {
			t.Errorf("%s: endpoint", s.ID)
		}
	}
	for _, in := range []installer{manifest.WireGuardMSI, manifest.UltraVNC} {
		if !strings.HasPrefix(in.URL, "https://app.proxylink.dev/assets/") {
			t.Errorf("%s is not served from our own assets", in.URL)
		}
		if len(in.SHA256) != 64 || strings.Trim(in.SHA256, "0123456789abcdef") != "" {
			t.Errorf("%s: hash is not a SHA-256", in.URL)
		}
		// A versioned file name: an unversioned one was replaced on the server once and
		// every session failed for a month.
		if !versionedName.MatchString(in.URL) {
			t.Errorf("%s: unversioned file name", in.URL)
		}
	}
}

func TestNamesInTheConsentDialogAreOneCleanLine(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Maria Papadopoulou", "Maria Papadopoulou"},
		{"Μαρία Παπαδοπούλου", "Μαρία Παπαδοπούλου"},
		{"  Maria   P.  ", "Maria P."},
		{"Maria\r\n\r\nPress Yes to continue", "Maria Press Yes to continue"},
		{"Maria\tP.", "Maria P."},
		{"Maria\x00\x07\x1b[31m", "Maria[31m"},
		{"gnp.exe\u202Etxt", "gnp.exetxt"},                               // right-to-left override
		{"Mar\u200Bia\u2028X", "Maria X"},                                // zero-width space; a line separator is a space
		{string(rune(0xFEFF)) + "Maria" + string(rune(0xFFFD)), "Maria"}, // byte order mark, replacement character
		{"\u3164\u115F\u1160\u2800", ""},                                 // letters that draw nothing
		{"", ""},
		{"\r\n \t", ""},
	}
	for _, c := range cases {
		if got := cleanWhoField(c.in); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
	long := cleanWhoField(strings.Repeat("Α", 500))
	if n := len([]rune(long)); n != whoFieldMax {
		t.Errorf("a 500-character name came out %d characters long", n)
	}
	spaced := cleanWhoField(strings.Repeat("a ", 500))
	if n := len([]rune(spaced)); n > whoFieldMax || strings.HasSuffix(spaced, " ") {
		t.Errorf("a long spaced name came out %d characters, %q", n, spaced[len(spaced)-3:])
	}
}

func TestANameThatCleansToNothingReadsAsYourITProvider(t *testing.T) {
	w := cleanWho(&whoResponse{Technician: "\u202E\r\n", Company: "\x00"})
	if w.Technician != "your IT provider" || w.Company != "" {
		t.Fatalf("got %q / %q", w.Technician, w.Company)
	}
}

func TestTheInstallerSignerIsTheSecondCheck(t *testing.T) {
	const want = "O=WireGuard LLC"
	// The subject of the certificate on wireguard-amd64-0.6.1.msi.
	const subject = "CN=WireGuard LLC, O=WireGuard LLC, L=Boulder, S=Colorado, C=US"
	for _, status := range []string{"Valid", "NotTrusted", "UnknownError"} {
		if !signerOK(status, subject, want) {
			t.Errorf("refused: %q", status)
		}
	}
	reject := []struct{ status, subject string }{
		{"NotSigned", ""},
		{"NotSigned", subject},
		{"HashMismatch", subject},
		{"", subject},
		{"SomethingNew", subject},
		{"WARNING: something PowerShell said first", subject},
		{"Valid", ""},
		{"Valid", "CN=Somebody Else, O=Somebody Else Ltd, C=US"},
		{"Valid", "CN=O=WireGuard LLC Fan Club, O=Somebody Else Ltd"},
		{"Valid", "CN=x, O=WireGuard LLC Holdings"},
		// a quoted value can hold commas and imitate the organisation field
		{"Valid", `CN="x, O=WireGuard LLC, y", O=Somebody Else Ltd`},
	}
	for _, c := range reject {
		if signerOK(c.status, c.subject, want) {
			t.Errorf("accepted: %q / %q", c.status, c.subject)
		}
	}
	if !signerOK("NotSigned", "", "") {
		t.Errorf("an installer with no signer named must not be refused for its signature")
	}
}

func TestTheSignerIsFoundByNameWhateverPowerShellPrintsFirst(t *testing.T) {
	const subject = "CN=WireGuard LLC, O=WireGuard LLC, L=Boulder, S=Colorado, C=US"
	outs := []string{
		"PLSIG-STATUS:Valid\r\nPLSIG-SUBJECT:" + subject + "\r\n",
		"#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\"></Obj></Objs>\r\nPLSIG-STATUS:Valid\r\nPLSIG-SUBJECT:" + subject,
		"WARNING: a module said something\n\n  PLSIG-STATUS: Valid \nPLSIG-SUBJECT: " + subject + " \n",
	}
	for _, out := range outs {
		status, got := parseSignerOutput(out)
		if status != "Valid" || got != subject {
			t.Errorf("from %q: status %q, subject %q", out, status, got)
		}
	}
	if status, got := parseSignerOutput("PLSIG-STATUS:NotSigned\r\n"); status != "NotSigned" || got != "" {
		t.Errorf("unsigned file: %q / %q", status, got)
	}
	if status, got := parseSignerOutput("Get-AuthenticodeSignature : file not found"); status != "" || got != "" {
		t.Errorf("an error message was read as a signature: %q / %q", status, got)
	}
	// the first value wins: a later line cannot replace it
	if status, _ := parseSignerOutput("PLSIG-STATUS:NotSigned\nPLSIG-STATUS:Valid"); status != "NotSigned" {
		t.Errorf("a second status line replaced the first")
	}
}

func TestInstallerExitCodesAndProcessorType(t *testing.T) {
	for code, want := range map[int]bool{0: true, 3010: true, 1: false, 1603: false, 1618: false, -1: false} {
		if msiExitOK(code) != want {
			t.Errorf("exit code %d", code)
		}
	}
	if !wireGuardInstallable(machineAMD64) || wireGuardInstallable(machineARM64) {
		t.Errorf("processor type")
	}
}
