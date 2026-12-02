package main

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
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

// ── removing the WireGuard this tool installed ───────────────────────────────────

var wgTestNow = time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)

const wgTestCode = "{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB}"

// A PC where everything says "remove": our marker from an hour ago, the same install still
// there, our tunnel gone and nobody else using WireGuard. Every case below changes this, so
// a test that passes proves which fact decided.
func wgRemovableFacts() wgFacts {
	created := time.Date(2026, 12, 2, 18, 59, 58, 123456700, time.UTC)
	return wgFacts{
		Marker: wgMarker{
			Present:       true,
			ProductCode:   wgTestCode,
			InstallSource: `C:\ProgramData\ProxyLinkSupport\`,
			InstallDate:   "20261202",
			FolderCreated: created,
			WrittenAt:     wgTestNow.Add(-time.Hour),
		},
		Now:                wgTestNow,
		ExeExists:          true,
		EntryPresent:       true,
		EntryInstallSource: `C:\ProgramData\ProxyLinkSupport\`,
		EntryInstallDate:   "20261202",
		FolderCreated:      created,
		OurTunnelGone:      true,
	}
}

func TestWireGuardIsRemovedWhenItIsOursAndNothingElseUsesIt(t *testing.T) {
	if action, reason := decideWireGuardRemoval(wgRemovableFacts()); action != wgRemove {
		t.Fatalf("not removed: %s", reason)
	}
	// Our own service name in the list is not somebody else's tunnel. (It cannot be there
	// with OurTunnelGone true on a real PC; this pins that the name is told apart.)
	f := wgRemovableFacts()
	f.TunnelServices = []string{`wireguardtunnel$PLSUPPORT`}
	if action, reason := decideWireGuardRemoval(f); action != wgRemove {
		t.Fatalf("our own tunnel service was counted as somebody else's: %s", reason)
	}
}

func TestEveryRuleThatLeavesWireGuardInstalled(t *testing.T) {
	cases := []struct {
		name   string
		change func(f *wgFacts)
		action wgAction
		reason string
	}{
		{"no marker", func(f *wgFacts) { f.Marker = wgMarker{} }, wgLeave, wgReasonNotOurs},
		{"marker fields without the marker itself", func(f *wgFacts) { f.Marker.Present = false }, wgLeave, wgReasonNotOurs},
		{"wireguard.exe is gone", func(f *wgFacts) { f.ExeExists = false }, wgLeaveAndDropMarker, wgReasonAlreadyGone},
		{"marker eight days old", func(f *wgFacts) { f.Marker.WrittenAt = wgTestNow.Add(-8 * 24 * time.Hour) }, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"marker with no date", func(f *wgFacts) { f.Marker.WrittenAt = time.Time{} }, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"marker dated after now", func(f *wgFacts) { f.Marker.WrittenAt = wgTestNow.Add(time.Minute) }, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"a question could not be asked", func(f *wgFacts) { f.ProbeFailed = true }, wgLeave, wgReasonCouldNotCheck},
		{"no Uninstall entry for our product code", func(f *wgFacts) { f.EntryPresent = false }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"another install source", func(f *wgFacts) { f.EntryInstallSource = `C:\Users\maria\Downloads\` }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"install source differs in case only", func(f *wgFacts) { f.EntryInstallSource = strings.ToLower(f.EntryInstallSource) }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"another install date", func(f *wgFacts) { f.EntryInstallDate = "20261203" }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"folder created at another time", func(f *wgFacts) { f.FolderCreated = f.FolderCreated.Add(100 * time.Nanosecond) }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"folder time unreadable now", func(f *wgFacts) { f.FolderCreated = time.Time{} }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"folder time unreadable in the marker and now", func(f *wgFacts) { f.FolderCreated, f.Marker.FolderCreated = time.Time{}, time.Time{} }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"marker's product code is not a product code", func(f *wgFacts) { f.Marker.ProductCode = "WireGuard" }, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"our tunnel is still there", func(f *wgFacts) { f.OurTunnelGone = false }, wgLeave, wgReasonOurTunnel},
		{"another tunnel service", func(f *wgFacts) { f.TunnelServices = []string{`WireGuardTunnel$office`} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"a ProxyLink deployment's tunnel", func(f *wgFacts) { f.TunnelServices = []string{`WireGuardTunnel$proxylink`} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"a tunnel whose name only starts like ours", func(f *wgFacts) { f.TunnelServices = []string{`WireGuardTunnel$plsupport2`} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"an encrypted config", func(f *wgFacts) { f.ConfigEntries = []string{"office.conf.dpapi"} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"a config not yet encrypted", func(f *wgFacts) { f.ConfigEntries = []string{"office.conf"} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"any file at all among the configs", func(f *wgFacts) { f.ConfigEntries = []string{"notes.txt"} }, wgLeaveAndDropMarker, wgReasonInUse},
		{"the manager service", func(f *wgFacts) { f.ManagerService = true }, wgLeaveAndDropMarker, wgReasonInUse},
		{"a WireGuard policy setting", func(f *wgFacts) { f.PolicyKeyHasValues = true }, wgLeaveAndDropMarker, wgReasonInUse},
		{"a ProxyLink deployment marker", func(f *wgFacts) { f.DeployMarker = true }, wgLeaveAndDropMarker, wgReasonInUse},
	}
	for _, c := range cases {
		f := wgRemovableFacts()
		c.change(&f)
		action, reason := decideWireGuardRemoval(f)
		if action == wgRemove {
			t.Errorf("%s: WireGuard would be REMOVED", c.name)
			continue
		}
		if action != c.action || reason != c.reason {
			t.Errorf("%s: got action %d %q, want %d %q", c.name, action, reason, c.action, c.reason)
		}
	}
}

// The order is part of the rule: which answer wins when two apply decides whether the
// marker survives.
func TestTheOrderOfTheWireGuardRules(t *testing.T) {
	otherTunnel := func(f *wgFacts) { f.TunnelServices = []string{`WireGuardTunnel$office`, ourTunnelService} }
	cases := []struct {
		name   string
		change func(f *wgFacts)
		action wgAction
		reason string
	}{
		{"no marker, and everything else wrong too", func(f *wgFacts) {
			*f = wgFacts{Now: wgTestNow, ProbeFailed: true, TunnelServices: []string{`WireGuardTunnel$office`}}
		}, wgLeave, wgReasonNotOurs},
		{"exe gone and marker expired", func(f *wgFacts) {
			f.ExeExists = false
			f.Marker.WrittenAt = wgTestNow.Add(-30 * 24 * time.Hour)
		}, wgLeaveAndDropMarker, wgReasonAlreadyGone},
		{"exe gone and a question could not be asked", func(f *wgFacts) {
			f.ExeExists, f.ProbeFailed = false, true
		}, wgLeaveAndDropMarker, wgReasonAlreadyGone},
		{"expired marker with another tunnel present", func(f *wgFacts) {
			f.Marker.WrittenAt = wgTestNow.Add(-8 * 24 * time.Hour)
			otherTunnel(f)
		}, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"expired marker and our tunnel still there", func(f *wgFacts) {
			f.Marker.WrittenAt = wgTestNow.Add(-8 * 24 * time.Hour)
			f.OurTunnelGone = false
		}, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"expired marker and a question could not be asked", func(f *wgFacts) {
			f.Marker.WrittenAt = wgTestNow.Add(-8 * 24 * time.Hour)
			f.ProbeFailed = true
		}, wgLeaveAndDropMarker, wgReasonMarkerExpired},
		{"a question could not be asked, and the entry looks missing", func(f *wgFacts) {
			f.ProbeFailed, f.EntryPresent = true, false
		}, wgLeave, wgReasonCouldNotCheck},
		{"a question could not be asked, and a tunnel was seen", func(f *wgFacts) {
			f.ProbeFailed = true
			otherTunnel(f)
		}, wgLeave, wgReasonCouldNotCheck},
		{"reinstalled by someone and our tunnel still there", func(f *wgFacts) {
			f.EntryInstallDate = "20261203"
			f.OurTunnelGone = false
		}, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"reinstalled by someone and in use", func(f *wgFacts) {
			f.EntryPresent = false
			otherTunnel(f)
		}, wgLeaveAndDropMarker, wgReasonReinstalled},
		{"our tunnel still there AND a question could not be asked", func(f *wgFacts) {
			f.OurTunnelGone, f.ProbeFailed = false, true
		}, wgLeave, wgReasonCouldNotCheck},
		{"an unread value and our tunnel still there", func(f *wgFacts) {
			f.EntryInstallDate = ""
			f.OurTunnelGone = false
		}, wgLeave, wgReasonCouldNotCheck},
		{"an unread value and another tunnel", func(f *wgFacts) {
			f.EntryInstallSource = ""
			otherTunnel(f)
		}, wgLeave, wgReasonCouldNotCheck},
		{"no entry for our product code, so nothing of it could be read", func(f *wgFacts) {
			f.EntryPresent, f.EntryInstallSource, f.EntryInstallDate = false, "", ""
		}, wgLeaveAndDropMarker, wgReasonReinstalled},
		// The one that keeps the marker although somebody else's tunnel is in plain sight:
		// while our own tunnel is still there the next run must be able to come back.
		{"our tunnel still there AND another tunnel", func(f *wgFacts) {
			f.OurTunnelGone = false
			otherTunnel(f)
		}, wgLeave, wgReasonOurTunnel},
		{"our tunnel still there and a config file", func(f *wgFacts) {
			f.OurTunnelGone = false
			f.ConfigEntries = []string{"plsupport.conf.dpapi"}
		}, wgLeave, wgReasonOurTunnel},
	}
	for _, c := range cases {
		f := wgRemovableFacts()
		c.change(&f)
		if action, reason := decideWireGuardRemoval(f); action != c.action || reason != c.reason {
			t.Errorf("%s: got action %d %q, want %d %q", c.name, action, reason, c.action, c.reason)
		}
	}
}

func TestAfterSevenDaysTheWireGuardWeInstalledIsTheCustomers(t *testing.T) {
	cases := []struct {
		age  time.Duration
		ours bool
	}{
		{0, true},
		{time.Second, true},
		{7*24*time.Hour - time.Second, true},
		{7 * 24 * time.Hour, true}, // "older than" seven days: the last instant still counts
		{7*24*time.Hour + time.Second, false},
		{8 * 24 * time.Hour, false},
		{-time.Second, false}, // the clock moved: the age cannot be known
	}
	for _, c := range cases {
		f := wgRemovableFacts()
		f.Marker.WrittenAt = wgTestNow.Add(-c.age)
		action, reason := decideWireGuardRemoval(f)
		if c.ours && action != wgRemove {
			t.Errorf("age %v: left (%s)", c.age, reason)
		}
		if !c.ours && (action != wgLeaveAndDropMarker || reason != wgReasonMarkerExpired) {
			t.Errorf("age %v: action %d %q", c.age, action, reason)
		}
	}
}

func TestOnlyAProductCodeReachesTheUninstaller(t *testing.T) {
	good := []string{
		wgTestCode,
		"{0b0a2b5c-6f1e-4d8a-9c3b-1234567890ab}",
		"{00000000-0000-0000-0000-000000000000}",
	}
	for _, v := range good {
		if !guidOK(v) {
			t.Errorf("refused: %q", v)
		}
	}
	bad := []string{
		"",
		"WireGuard",
		"0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB",                       // no braces
		"{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB",                      // one brace
		"0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB}",                      //
		"{0B0A2B5C6F1E4D8A9C3B1234567890AB}",                         // no dashes
		"{0B0A2B5C-6F1E-4D8A-9C3B-1234567890A}",                      // one digit short
		"{0B0A2B5C-6F1E-4D8A-9C3B-1234567890ABC}",                    // one digit long
		"{0B0A2B5C-6F1E-4D8A-9C3B1-234567890AB}",                     // a dash in the wrong place
		"{0B0A2B5G-6F1E-4D8A-9C3B-1234567890AB}",                     // not hex
		" " + wgTestCode,                                             //
		wgTestCode + " ",                                             //
		wgTestCode + "\n",                                            // a line break after it
		wgTestCode + " /i evil.msi",                                  // a second argument
		wgTestCode + "\n" + wgTestCode,                               // two of them
		"/i " + wgTestCode,                                           //
		"{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB}}",                    //
		"{{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB}",                    //
		"(0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB)",                     //
		"{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AB}_is1",                 // an Inno Setup entry
		"{0B0A2B5C\u20106F1E\u20104D8A\u20109C3B\u20101234567890AB}", // dashes that are not the dash
	}
	for _, v := range bad {
		if guidOK(v) {
			t.Errorf("accepted: %q", v)
		}
	}
}

func TestWhatTheUninstallersAnswerMeans(t *testing.T) {
	cases := []struct {
		name      string
		exit      int
		timedOut  bool
		entryGone bool
		result    wgUninstallResult
		reason    string
	}{
		{"0, and Windows no longer lists it", 0, false, true, wgUninstallRemoved, wgReasonRemoved},
		{"0, but Windows still lists it", 0, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"restart owed, entry gone", 3010, false, true, wgUninstallRemoved, wgReasonRemoved},
		{"restart owed, entry still there", 3010, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"unknown product", 1605, false, true, wgUninstallGone, wgReasonAlreadyGone},
		{"unknown product, entry still listed", 1605, false, false, wgUninstallGone, wgReasonAlreadyGone},
		{"another installation is running", 1618, false, false, wgUninstallKeep, wgReasonUninstallBusy},
		{"another installation is running, entry unreadable", 1618, false, true, wgUninstallKeep, wgReasonUninstallBusy},
		{"fatal error", 1603, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"fatal error although the entry is gone", 1603, false, true, wgUninstallKeep, wgReasonUninstallFailed},
		{"cancelled", 1602, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"1641, Windows started a restart, entry gone", 1641, false, true, wgUninstallKeep, wgReasonUninstallFailed},
		{"1641, entry still there", 1641, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"exit 1", 1, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"msiexec could not be started", -1, false, false, wgUninstallKeep, wgReasonUninstallFailed},
		{"timeout", -1, true, false, wgUninstallKeep, wgReasonUninstallTimeout},
		{"timeout, although the entry went", 1, true, true, wgUninstallKeep, wgReasonUninstallTimeout},
		{"timeout reported with exit 0", 0, true, true, wgUninstallKeep, wgReasonUninstallTimeout},
	}
	for _, c := range cases {
		result, reason := wireGuardUninstallOutcome(c.exit, c.timedOut, c.entryGone)
		if result != c.result || reason != c.reason {
			t.Errorf("%s: got %d %q, want %d %q", c.name, result, reason, c.result, c.reason)
		}
	}
}

func TestEverythingHasBeenRemovedIsOnlySaidWhenItIsTrue(t *testing.T) {
	const reassurance = "No connection of ours remains on this PC."
	const again = "Start this tool again"
	ours := func(reason string) wgOutcome {
		return wgOutcome{Installed: true, TunnelGone: true, MarkerSeen: true, Reason: reason}
	}
	cases := []struct {
		name               string
		o                  wgOutcome
		finished, oursLeft bool
		everything         bool
		seconds            int
		contains           string
	}{
		{"WireGuard removed", wgOutcome{Removed: true, TunnelGone: true, MarkerSeen: true, Reason: wgReasonRemoved}, true, false, true, closeAfterClean, "including WireGuard"},
		{"removed, file lingers until a restart", wgOutcome{Removed: true, Installed: true, TunnelGone: true, MarkerSeen: true}, true, false, true, closeAfterClean, "including WireGuard"},
		{"no WireGuard on the PC at all", wgOutcome{TunnelGone: true, Reason: wgReasonNotOurs}, true, false, true, closeAfterClean, "Everything has been removed."},
		{"no WireGuard, but our tunnel entry is still there", wgOutcome{Reason: wgReasonNotOurs}, true, false, false, closeAfterLeft, again},
		{"the customer's own WireGuard", wgOutcome{Installed: true, TunnelGone: true, Reason: wgReasonNotOurs}, true, false, false, closeAfterClean, "was already on this PC"},
		{"the customer's own WireGuard, our tunnel still in it", wgOutcome{Installed: true, Reason: wgReasonNotOurs}, true, false, false, closeAfterLeft, again},
		{"ours, something else uses it", ours(wgReasonInUse), true, true, false, closeAfterLeft, "something else on this PC uses it"},
		{"ours, marker expired", ours(wgReasonMarkerExpired), true, true, false, closeAfterLeft, "it was already on this PC"},
		{"ours, reinstalled", ours(wgReasonReinstalled), true, true, false, closeAfterLeft, "it was already on this PC"},
		{"ours, Windows busy", ours(wgReasonUninstallBusy), true, true, false, closeAfterLeft, "Windows was busy"},
		{"ours, uninstall failed", ours(wgReasonUninstallFailed), true, true, false, closeAfterLeft, "Windows was busy"},
		{"ours, uninstall timed out", ours(wgReasonUninstallTimeout), true, true, false, closeAfterLeft, "Windows was busy"},
		{"ours, could not check", ours(wgReasonCouldNotCheck), true, true, false, closeAfterLeft, "could not confirm that nothing else uses WireGuard"},
		{"ours, Windows does not know the product but the file is there", ours(wgReasonAlreadyGone), true, true, false, closeAfterLeft, "Windows no longer lists WireGuard"},
		{"installed this run, no marker could be written", wgOutcome{Installed: true, TunnelGone: true, Reason: wgReasonNotOurs}, true, true, false, closeAfterLeft, "could not confirm that it is safe"},
		{"our tunnel is still there", wgOutcome{Installed: true, MarkerSeen: true, Reason: wgReasonOurTunnel}, true, true, false, closeAfterLeft, again},
		{"not started as administrator", wgOutcome{Installed: true, MarkerSeen: true, Reason: wgReasonNotElevated}, true, true, false, closeAfterLeft, "not started as administrator, so nothing could be removed"},
		{"not started as administrator, no WireGuard", wgOutcome{TunnelGone: true, Reason: wgReasonNotElevated}, true, false, false, closeAfterLeft, "not started as administrator"},
		{"setup was still running", wgOutcome{Installed: true, Reason: wgReasonSetupRunning}, false, true, false, closeAfterLeft, again},
		{"setup was still running, no WireGuard yet", wgOutcome{TunnelGone: true, Reason: wgReasonSetupRunning}, false, false, false, closeAfterLeft, again},
		// Cannot happen (a removal needs the tunnel gone first), and still must not be called clean.
		{"removed, yet our tunnel entry is reported there", wgOutcome{Removed: true, MarkerSeen: true}, true, false, false, closeAfterLeft, again},
	}
	for _, c := range cases {
		detail, seconds := closingText(c.o, c.finished, c.oursLeft)
		if got := strings.Contains(detail, "Everything has been removed"); got != c.everything {
			t.Errorf("%s: says everything was removed = %v: %q", c.name, got, detail)
		}
		if seconds != c.seconds {
			t.Errorf("%s: closes after %d seconds", c.name, seconds)
		}
		if !strings.Contains(detail, c.contains) {
			t.Errorf("%s: %q does not say %q", c.name, detail, c.contains)
		}
		// The reassurance is a promise about the tunnel: never while it is still there, never
		// when setup was still running, never when nothing could be removed.
		promised := strings.Contains(detail, reassurance)
		if promised && (!c.o.TunnelGone || !c.finished || c.o.Reason == wgReasonNotElevated) {
			t.Errorf("%s: promises no connection of ours: %q", c.name, detail)
		}
		// Whenever WireGuard stays and the tunnel is verifiably gone, the promise is made.
		stays := c.finished && c.o.Installed && !c.o.Removed && c.o.Reason != wgReasonNotElevated
		if stays && c.o.TunnelGone && !promised {
			t.Errorf("%s: WireGuard stays and the customer is not told it holds nothing of ours: %q", c.name, detail)
		}
		// And when the tunnel is not gone, that is said, with what to do about it.
		if c.finished && !c.o.TunnelGone && !strings.Contains(detail, again) {
			t.Errorf("%s: our tunnel is not gone and the text does not say how to finish: %q", c.name, detail)
		}
		// Only Windows being busy may be blamed on Windows being busy.
		busy := c.o.Reason == wgReasonUninstallBusy || c.o.Reason == wgReasonUninstallFailed || c.o.Reason == wgReasonUninstallTimeout
		if strings.Contains(detail, "Windows was busy") && !busy {
			t.Errorf("%s: blames Windows being busy: %q", c.name, detail)
		}
		shown := closingCountdown(detail, seconds)
		if strings.ContainsRune(shown, '\u2014') || strings.Count(shown, "\n") > 2 {
			t.Errorf("%s: wording or more than three lines: %q", c.name, shown)
		}
		for _, line := range strings.Split(shown, "\n") {
			if len(line) > 100 {
				t.Errorf("%s: a line of %d characters will not fit the window: %q", c.name, len(line), line)
			}
		}
	}
}

func TestTheWindowAlwaysSaysWhenItCloses(t *testing.T) {
	if closeAfterClean != 10 || closeAfterLeft != 30 {
		t.Fatalf("closing times changed: %d and %d", closeAfterClean, closeAfterLeft)
	}
	if got := closingCountdown("Everything has been removed.", 10); got != "Everything has been removed.\nThis window closes in 10 seconds." {
		t.Errorf("%q", got)
	}
	if got := closingCountdown("x", 1); got != "x\nThis window closes in 1 second." {
		t.Errorf("%q", got)
	}
}

// What may be written down as "we installed this WireGuard".
func TestTheMarkerIsWrittenOnlyForAnInstallThatIsPlainlyOurs(t *testing.T) {
	one := wgEntry{Code: wgTestCode, InstallSource: `C:\ProgramData\ProxyLinkSupport\`, InstallDate: "20261202"}
	other := wgEntry{Code: "{11111111-2222-3333-4444-555555555555}", InstallSource: `C:\Users\maria\Downloads\`, InstallDate: "20250101"}
	with := func(change func(e *wgEntry)) wgEntry { e := one; change(&e); return e }
	cases := []struct {
		name          string
		before, after []wgEntry
		write         bool
	}{
		{"none before, one after", nil, []wgEntry{one}, true},
		{"one before", []wgEntry{other}, []wgEntry{one}, false},
		{"the same one before", []wgEntry{one}, []wgEntry{one}, false},
		{"one before, in the 32-bit view", []wgEntry{with(func(e *wgEntry) { e.View32 = true })}, []wgEntry{one}, false},
		{"none after", nil, nil, false},
		{"two after", nil, []wgEntry{one, other}, false},
		{"one after and a second in the 32-bit view", nil, []wgEntry{one, with(func(e *wgEntry) { e.View32 = true })}, false},
		{"the one after is in the 32-bit view", nil, []wgEntry{with(func(e *wgEntry) { e.View32 = true })}, false},
		{"the one after is not a product code", nil, []wgEntry{with(func(e *wgEntry) { e.Code = "WireGuard" })}, false},
		{"no install source", nil, []wgEntry{with(func(e *wgEntry) { e.InstallSource = "" })}, false},
		{"no install date", nil, []wgEntry{with(func(e *wgEntry) { e.InstallDate = "" })}, false},
		{"neither", nil, []wgEntry{with(func(e *wgEntry) { e.InstallSource, e.InstallDate = "", "" })}, false},
	}
	for _, c := range cases {
		entry, ok := wgMarkerEntry(c.before, c.after)
		if ok != c.write {
			t.Errorf("%s: marker written = %v", c.name, ok)
		}
		if ok && entry != one {
			t.Errorf("%s: wrote down another entry: %+v", c.name, entry)
		}
		if !ok && entry != (wgEntry{}) {
			t.Errorf("%s: refused, and still handed back an entry", c.name)
		}
	}
}

func TestProductCodesAreComparedWithoutRegardToCase(t *testing.T) {
	lower := strings.ToLower(wgTestCode)
	if !sameProductCode(wgTestCode, wgTestCode) || !sameProductCode(wgTestCode, lower) || !sameProductCode(lower, wgTestCode) {
		t.Errorf("the same product code in another case was called different")
	}
	different := [][2]string{
		{wgTestCode, "{0B0A2B5C-6F1E-4D8A-9C3B-1234567890AC}"},
		{wgTestCode, ""},
		{"", ""},
		{"WireGuard", "wireguard"},
		{wgTestCode, wgTestCode + " "},
		{wgTestCode + "\n", wgTestCode + "\n"},
	}
	for _, d := range different {
		if sameProductCode(d[0], d[1]) {
			t.Errorf("called the same: %q and %q", d[0], d[1])
		}
	}
}

// Two values that could not be read are both empty. They are not a match.
func TestAnEmptyValueNeverMatchesAnEmptyValue(t *testing.T) {
	cases := map[string]func(f *wgFacts){
		"both install sources empty": func(f *wgFacts) { f.Marker.InstallSource, f.EntryInstallSource = "", "" },
		"both install dates empty":   func(f *wgFacts) { f.Marker.InstallDate, f.EntryInstallDate = "", "" },
		"all four empty": func(f *wgFacts) {
			f.Marker.InstallSource, f.EntryInstallSource, f.Marker.InstallDate, f.EntryInstallDate = "", "", "", ""
		},
		"the marker's install source empty": func(f *wgFacts) { f.Marker.InstallSource = "" },
		"the marker's install date empty":   func(f *wgFacts) { f.Marker.InstallDate = "" },
		"the entry's install source empty":  func(f *wgFacts) { f.EntryInstallSource = "" },
		"the entry's install date empty":    func(f *wgFacts) { f.EntryInstallDate = "" },
	}
	for name, change := range cases {
		f := wgRemovableFacts()
		change(&f)
		// Kept, not dropped: an unread value is a failed read, and a later run can read it.
		if action, reason := decideWireGuardRemoval(f); action != wgLeave || reason != wgReasonCouldNotCheck {
			t.Errorf("%s: action %d %q", name, action, reason)
		}
	}
}

func TestTellServerReady(t *testing.T) {
	lost := errors.New("lost")
	cases := []struct {
		name        string
		posts       []error // answer of each try
		activeOnTry int     // the server says "active" from this failed try on (0 = never)
		stopOnPause int     // the session is stopped at this pause (0 = never)
		want        bool
		wantPosts   int
	}{
		{"first try answers", []error{nil}, 0, 0, true, 1},
		{"second try answers", []error{lost, nil}, 0, 0, true, 2},
		{"third try answers", []error{lost, lost, nil}, 0, 0, true, 3},
		{"never answers", []error{lost, lost, lost}, 0, 0, false, 3},
		{"arrived, the answer was lost", []error{lost}, 1, 0, true, 1},
		{"refused on the second try because the first arrived", []error{lost, lost}, 2, 0, true, 2},
		{"stopped while waiting", []error{lost, lost, lost}, 0, 1, false, 1},
	}
	for _, c := range cases {
		posts, pauses := 0, 0
		got := tellServerReady(
			func() error { posts++; return c.posts[posts-1] },
			func() bool { return c.activeOnTry > 0 && posts >= c.activeOnTry },
			func() bool { pauses++; return pauses != c.stopOnPause },
		)
		if got != c.want || posts != c.wantPosts {
			t.Errorf("%s: got %v after %d tries, want %v after %d", c.name, got, posts, c.want, c.wantPosts)
		}
	}
}
