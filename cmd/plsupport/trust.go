// What this build trusts, and the one check every server answer passes before it touches
// the machine.
//
// Deliberately NOT behind the windows build tag, for the same reason as server.go: these are
// the checks standing between a server that lies and a signed binary that would believe it,
// so they are pure functions that `go test` can reach on any machine. See trust_test.go.
//
// The rule: the server's answer may choose among values compiled in here; it never supplies
// one. Up to v9 the tunnel's peer, endpoint, routes and DNS, and the firewall rule's remote
// address, were all written to the customer's PC exactly as the answer spelled them. A
// server that lied (or anything that could answer in its place) could route the PC's traffic
// through itself, change its DNS, or open the screen-sharing port to an address of its
// choosing, with our signature on the program doing it.

package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// wgServer is one ProxyLink tunnel server. Today there is one. A second one is one more
// entry here and a new build, which customers download fresh for every session anyway.
type wgServer struct {
	ID        string // stable name, for logs and for the day there are two
	PublicKey string // the server's WireGuard public key, base64
	Endpoint  string // host:port the tunnel dials
	ServerIP  string // the one address inside the tunnel that ever connects to this PC
	Range     string // the range this server hands session addresses from
}

// installer is a file this tool downloads and runs as Administrator.
type installer struct {
	URL    string
	SHA256 string
	Signer string // must appear in the signing certificate's subject; empty = not checked
}

type trustManifest struct {
	Serial       int
	APIHosts     []string // the only hosts -server= may name. See allowedServer.
	Servers      []wgServer
	WireGuardMSI installer
	UltraVNC     installer
}

// manifest is compiled in and never fetched. The tool runs once and is downloaded fresh, so
// it has nowhere durable to remember "the newest list I have seen"; a list it fetched could
// be an old one replayed, and the server it would fetch it from is the party being checked.
//
// The WireGuard public key and the endpoint are pinned on purpose. Changing either on the server stops
// every copy of this build from connecting (they fail closed with "unexpected tunnel
// settings"), so a change needs a new build first. Restoring the server from backup keeps
// the key, and the endpoint is a hostname, so moving to another address needs nothing here.
var manifest = trustManifest{
	Serial:   1,
	APIHosts: []string{"app.proxylink.dev", "proxylink.dev"},
	Servers: []wgServer{{
		ID:        "fsn1-1",
		PublicKey: "lkZBGP2LouNDBJCXhDvHQQRP+fdAuuIjdnFKEqCIUng=",
		Endpoint:  "vpn.proxylink.dev:51820",
		ServerIP:  "10.100.0.1",
		Range:     "10.100.0.0/16",
	}},
	// A versioned name and a pinned hash, like UltraVNC below. Up to v9 this was WireGuard's
	// bootstrapper, which fetches whatever MSI is newest, so there was nothing to pin and a
	// valid signature from anybody at all was accepted.
	WireGuardMSI: installer{
		URL:    "https://app.proxylink.dev/assets/wireguard-amd64-0.6.1.msi",
		SHA256: "3721a8f12b0b8ed4d9a3120b0438ebc034ea36057d8256a88e57a773e6f46ff8",
		Signer: "O=WireGuard LLC",
	},
	// A versioned name, on purpose. Up to v9 this was the unversioned ultravnc-setup.exe; on
	// 2026-10-10 the server replaced that file with 1.8.3.0 for its own deploy scripts, the
	// hash stopped matching, and every session on a PC without UltraVNC failed at this step
	// for a month. If the asset is ever replaced, this entry must be updated and the tool
	// rebuilt and re-signed.
	UltraVNC: installer{
		URL:    "https://app.proxylink.dev/assets/ultravnc-setup-1.8.3.0.exe",
		SHA256: "e9c22419ef3128a707b0d004a2c58e25459528c5c12d104dea56e5e662bd131e",
	},
}

// registerResponse is the server's answer to /register.
//
// It has no AllowedIPs and no DNS field any more. The server still sends both (builds up to
// v9 read them); this build does not decode them, so there is nothing to forget to check.
type registerResponse struct {
	VpnIP           string `json:"vpn_ip"`
	PresharedKey    string `json:"preshared_key"`
	ServerPublicKey string `json:"server_public_key"`
	Endpoint        string `json:"endpoint"`
	Keepalive       int    `json:"keepalive"`
	VncPasswordIni  string `json:"vnc_password_ini"`
	ExpiresAt       string `json:"expires_at"`

	// The server's own clock, read from the response's Date header, so the expiry above can
	// be turned into a duration without trusting this machine's time. See sessionLifeFrom.
	serverNow time.Time
}

// whoResponse is who the server says is asking to connect.
type whoResponse struct {
	Technician string `json:"technician"`
	Company    string `json:"company"`
	// What the server says about this build: see version.go. Read only through updateState.
	Update string `json:"update"`
}

// errUnexpected is the only thing the customer is told. Which field was wrong is of no use
// to them and of some use to whoever sent it.
var errUnexpected = fmt.Errorf("the server sent unexpected tunnel settings, so no tunnel was set up. Ask your technician for a new code")

// validateRegister checks every field of the answer and returns the compiled-in server it
// names. Nothing on the machine has been modified when this runs, and nothing is if it fails.
func validateRegister(reg *registerResponse) (*wgServer, error) {
	if reg == nil {
		return nil, errUnexpected
	}

	var srv *wgServer
	for i := range manifest.Servers {
		s := &manifest.Servers[i]
		// Both must match the same entry: a known key with another server's endpoint is not
		// a server we know.
		if reg.ServerPublicKey == s.PublicKey && reg.Endpoint == s.Endpoint {
			srv = s
			break
		}
	}
	if srv == nil {
		return nil, errUnexpected
	}

	if !sessionAddressOK(reg.VpnIP, srv) {
		return nil, errUnexpected
	}
	if !wgKeyOK(reg.PresharedKey) {
		return nil, errUnexpected
	}
	if reg.Keepalive < 0 || reg.Keepalive > 65535 {
		return nil, errUnexpected
	}
	if !vncIniValueOK(reg.VncPasswordIni) {
		return nil, errUnexpected
	}
	return srv, nil
}

// sessionAddressOK: one dotted IPv4 address, inside the server's range, and not the
// server's own address, the network address or the broadcast address.
func sessionAddressOK(v string, srv *wgServer) bool {
	ip := net.ParseIP(v)
	if ip == nil || ip.To4() == nil || strings.ContainsAny(v, ":/ \t\r\n") {
		return false
	}
	ip4 := ip.To4()
	// The canonical spelling only: ParseIP is strict today, and this keeps it so whatever a
	// later Go accepts, because the string goes into a config file.
	if ip4.String() != v {
		return false
	}
	_, block, err := net.ParseCIDR(srv.Range)
	if err != nil || !block.Contains(ip4) {
		return false
	}
	if ip4.Equal(net.ParseIP(srv.ServerIP)) || ip4.Equal(block.IP.To4()) {
		return false
	}
	broadcast := make(net.IP, 4)
	for i := range broadcast {
		broadcast[i] = block.IP.To4()[i] | ^block.Mask[i]
	}
	return !ip4.Equal(broadcast)
}

// wgKeyOK: standard base64 of exactly 32 bytes, which is what every WireGuard key is. It
// also means the value cannot carry a line break into the config.
func wgKeyOK(v string) bool {
	if len(v) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(v)
	return err == nil && len(raw) == 32
}

// vncIniValueOK: the value UltraVNC stores for a password, 8 bytes and one checksum byte as
// 18 uppercase hex digits (VncPassword::ultravncIni on the server). It is written into an ini
// file verbatim, so anything else, a line break above all, would let the answer add settings
// of its own to the customer's VNC server.
func vncIniValueOK(v string) bool {
	if len(v) != 18 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// buildWgConf writes the tunnel config. The peer, the endpoint and the route come from the
// compiled-in entry, never from the answer, and the route is the server's one address: the
// session needs nothing else, and a wider route would carry the customer's own traffic.
//
// No DNS line. The tunnel carries one address and no resolver lives behind it for this
// tool; the line used to name a public resolver the tunnel did not even route to, and on a
// PC joined to a domain a DNS server on a tunnel adapter can take over name resolution for
// the length of the session.
func buildWgConf(privateKey string, reg *registerResponse, srv *wgServer) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\nPersistentKeepalive = %d\n",
		privateKey, reg.VpnIP, srv.PublicKey, reg.PresharedKey, srv.ServerIP, srv.Endpoint, reg.Keepalive)
}

// firewallRemote is the only address the screen-sharing rule admits.
func firewallRemote(srv *wgServer) string {
	return srv.ServerIP + "/32"
}

const whoFieldMax = 80

// cleanWhoField makes a name from the server safe to show in the consent dialog: one line,
// no control or invisible formatting characters (a right-to-left override can make a name
// read as a different one), at most whoFieldMax characters. The dialog's own sentences must
// stay the dialog's: a name with line breaks in it could push them off the screen and put
// its own text where the warning was.
func cleanWhoField(v string) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range v {
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == unicode.ReplacementChar ||
			// letters that draw nothing: Hangul fillers and the blank Braille cell
			r == 0x3164 || r == 0x115F || r == 0x1160 || r == 0xFFA0 || r == 0x2800 {
			continue
		}
		if n >= whoFieldMax {
			break
		}
		if space {
			// Room for the space AND the character after it, or the name would end in a space.
			if n+1 >= whoFieldMax {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// cleanWho applies cleanWhoField to both names. A technician that cleans to nothing gets
// the same generic phrase the server uses, so the dialog's sentence still reads.
func cleanWho(w *whoResponse) *whoResponse {
	out := &whoResponse{
		Technician: cleanWhoField(w.Technician),
		Company:    cleanWhoField(w.Company),
		Update:     updateState(w.Update),
	}
	if out.Technician == "" {
		out.Technician = "your IT provider"
	}
	return out
}

// Prefixes verifySigner asks PowerShell to print, so the two values are found by name and
// not by position: PowerShell can print a warning or a progress block of its own first.
const (
	sigStatusPrefix  = "PLSIG-STATUS:"
	sigSubjectPrefix = "PLSIG-SUBJECT:"
)

// parseSignerOutput picks the status and the certificate subject out of PowerShell's output.
func parseSignerOutput(out string) (status, subject string) {
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, sigStatusPrefix); ok && status == "" {
			status = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, sigSubjectPrefix); ok && subject == "" {
			subject = strings.TrimSpace(v)
		}
	}
	return
}

// signerOK decides whether an installer's signature is acceptable as the second check, after
// the pinned hash has already matched. status and subject are what Windows reports
// (Get-AuthenticodeSignature).
//
// "Valid", or the two answers an old or offline PC gives for a good signature when it lacks
// the root certificates; the hash has already proved these are the exact bytes this build
// was pinned against. Anything else is refused: unsigned, a signature that does not match
// the content, or a status this build has never heard of. A subject with a quoted value is
// refused too, because a quoted value can hold commas and so imitate another field.
func signerOK(status, subject, want string) bool {
	if want == "" {
		return true
	}
	switch status {
	case "Valid", "NotTrusted", "UnknownError":
	default:
		return false
	}
	if strings.ContainsAny(subject, "\"\\") {
		return false
	}
	for _, part := range strings.Split(subject, ",") {
		if strings.TrimSpace(part) == want {
			return true
		}
	}
	return false
}

// msiExitOK: 0 is installed, 3010 is installed and Windows wants a restart some time.
func msiExitOK(code int) bool {
	return code == 0 || code == 3010
}

// Machine types as Windows reports them (IMAGE_FILE_MACHINE_*).
const (
	machineAMD64 = 0x8664
	machineARM64 = 0xAA64
)

// wireGuardInstallable says whether the one installer this build names fits the PC. It is
// the x64 one, and WireGuard's installer refuses to run on an ARM PC.
func wireGuardInstallable(nativeMachine uint16) bool {
	return nativeMachine != machineARM64
}

// ── removing the WireGuard this tool installed ───────────────────────────────────
//
// Up to v10 WireGuard was never uninstalled: a PC that had none before a session kept it
// afterwards. It is removed now, when and only when every sign on the machine says it is
// still the copy this tool installed and nothing else has started to use it. Each rule below
// that is unsure answers "leave". A WireGuard left behind is idle software; a WireGuard
// removed from under somebody's own VPN is damage we would never hear about.

// tunnelName is the one tunnel this tool creates. Here and not in main.go so the decision
// below, which must tell our tunnel from everybody else's, can be tested on any machine.
const tunnelName = "plsupport"

const (
	wgTunnelServicePrefix = `WireGuardTunnel$`
	ourTunnelService      = wgTunnelServicePrefix + tunnelName
)

// After a week the WireGuard we installed is treated as the customer's, whatever else is
// true. Somebody who saw it on the PC for that long may have come to rely on it being there.
const wgMarkerLife = 7 * 24 * time.Hour

// guidShape is a Windows Installer product code and nothing else. The value is handed to
// msiexec as an argument, so nothing that is not exactly this shape may reach it.
var guidShape = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

func guidOK(v string) bool {
	return guidShape.MatchString(v)
}

// wgEntry is one Uninstall entry Windows holds for WireGuard's own installer.
type wgEntry struct {
	Code          string // the subkey's name, which for an MSI product is its product code
	InstallSource string
	InstallDate   string
	View32        bool // found in the 32-bit view of the registry
}

// theWireGuardEntryOf returns the entry when there is exactly one, it is in the 64-bit view
// (the installer this build names is the x64 one) and its name is a product code. Zero, two,
// or anything odd is "no unambiguous entry".
func theWireGuardEntryOf(entries []wgEntry) (wgEntry, bool) {
	if len(entries) != 1 || entries[0].View32 || !guidOK(entries[0].Code) {
		return wgEntry{}, false
	}
	return entries[0], true
}

// wgMarkerEntry says whether our install may be written down as ours, and from which entry.
// before is what Windows listed before we ran the installer, after is what it lists now.
//
// Nothing before: wireguard.exe being absent is how a run decides the PC has no WireGuard,
// but Windows may still hold an entry for one (a broken install, a folder deleted by hand),
// and installing over that repairs or upgrades THEIR product. Exactly one after. And that
// one must say where and when it was installed: those two values are how a later run tells
// this install from another, and two empty values would "match" any other two empty values.
func wgMarkerEntry(before, after []wgEntry) (wgEntry, bool) {
	if len(before) != 0 {
		return wgEntry{}, false
	}
	entry, ok := theWireGuardEntryOf(after)
	if !ok || entry.InstallSource == "" || entry.InstallDate == "" {
		return wgEntry{}, false
	}
	return entry, true
}

// sameProductCode: both are product codes and they are the same one. The registry does not
// care about the case of a key name, so neither does this.
func sameProductCode(a, b string) bool {
	return guidOK(a) && guidOK(b) && strings.EqualFold(a, b)
}

// wgMarker is what this tool wrote down after its own install of WireGuard succeeded. It
// outlives the session: it is the only evidence that the WireGuard on this PC is ours.
type wgMarker struct {
	Present       bool
	ProductCode   string
	InstallSource string
	InstallDate   string
	FolderCreated time.Time // creation time of the WireGuard folder when we installed
	WrittenAt     time.Time
}

// wgFacts is everything the decision looks at. Gathered by thin wrappers in main.go; the
// decision itself touches nothing.
type wgFacts struct {
	Marker wgMarker
	Now    time.Time

	ExeExists bool
	// One of the questions below could not be asked (a registry read or the service list
	// failed). "Could not ask" is never read as "nothing there".
	ProbeFailed bool

	// The Uninstall entry Windows holds for WireGuard right now, when there is exactly one
	// and its product code is the marker's.
	EntryPresent       bool
	EntryInstallSource string
	EntryInstallDate   string
	FolderCreated      time.Time // creation time of the WireGuard folder now

	ConfigEntries      []string // anything at all in Data\Configurations
	TunnelServices     []string // every service named WireGuardTunnel$..., in any state
	ManagerService     bool     // somebody opened the WireGuard window
	PolicyKeyHasValues bool     // HKLM\SOFTWARE\WireGuard holds a setting
	DeployMarker       bool     // a ProxyLink deployment lives on this PC
	OurTunnelGone      bool     // our service and both copies of our config are verifiably gone
}

type wgAction int

const (
	wgLeave              wgAction = iota // leave WireGuard, keep the marker
	wgLeaveAndDropMarker                 // leave WireGuard, and it is the customer's from now on
	wgRemove
)

// Reasons. Short and stable: they choose the sentence the customer reads.
const (
	wgReasonNotOurs       = "not-ours"
	wgReasonAlreadyGone   = "already-gone"
	wgReasonMarkerExpired = "marker-expired"
	wgReasonCouldNotCheck = "could-not-check"
	wgReasonReinstalled   = "reinstalled-by-someone"
	wgReasonOurTunnel     = "our-tunnel-still-there"
	wgReasonInUse         = "in-use"
	wgReasonRemove        = "ours-and-unused"

	// What the uninstall itself can add.
	wgReasonRemoved          = "removed"
	wgReasonUninstallBusy    = "uninstall-busy"
	wgReasonUninstallFailed  = "uninstall-failed"
	wgReasonUninstallTimeout = "uninstall-timeout"
	wgReasonNotElevated      = "not-elevated"
	wgReasonSetupRunning     = "setup-still-running"
)

// decideWireGuardRemoval says whether the WireGuard on this PC may be uninstalled.
//
// THE ORDER IS THE RULE. The first three need nothing but the marker, the clock and one file,
// so they are answered even when the rest could not be asked. "Somebody else installed it"
// comes before anything about use, because a WireGuard that is not ours is not ours however
// idle it looks. Our own tunnel still being there keeps the marker (a later run can finish);
// every sign of somebody else's use drops it for good.
func decideWireGuardRemoval(f wgFacts) (wgAction, string) {
	if !f.Marker.Present {
		return wgLeave, wgReasonNotOurs
	}
	if !f.ExeExists {
		return wgLeaveAndDropMarker, wgReasonAlreadyGone
	}
	// A marker with no readable date, or one dated after now, is a marker whose age cannot
	// be known (consumer PCs run with wrong clocks, and they get corrected). Unknown age is
	// treated as too old.
	age := f.Now.Sub(f.Marker.WrittenAt)
	if f.Marker.WrittenAt.IsZero() || age < 0 || age > wgMarkerLife {
		return wgLeaveAndDropMarker, wgReasonMarkerExpired
	}
	if f.ProbeFailed {
		return wgLeave, wgReasonCouldNotCheck
	}
	// A marker whose product code is not a product code is not evidence of anything.
	if !guidOK(f.Marker.ProductCode) || !f.EntryPresent {
		return wgLeaveAndDropMarker, wgReasonReinstalled
	}
	// EMPTY DOES NOT EQUAL EMPTY. A value that could not be read comes back empty, on either
	// side, and two unread values must never count as a match. It is "could not check" and
	// the marker is KEPT: we never write a marker with an empty value, so an empty one here
	// is a failed read, and dropping the marker over a failed read would strand our own
	// WireGuard on the PC for good. Keeping it cannot lead to a removal, because a later run
	// has to pass this same line with real values, and the marker still expires in a week.
	if f.Marker.InstallSource == "" || f.Marker.InstallDate == "" ||
		f.EntryInstallSource == "" || f.EntryInstallDate == "" {
		return wgLeave, wgReasonCouldNotCheck
	}
	if f.EntryInstallSource != f.Marker.InstallSource ||
		f.EntryInstallDate != f.Marker.InstallDate ||
		f.Marker.FolderCreated.IsZero() || !f.FolderCreated.Equal(f.Marker.FolderCreated) {
		return wgLeaveAndDropMarker, wgReasonReinstalled
	}
	if !f.OurTunnelGone {
		return wgLeave, wgReasonOurTunnel
	}
	for _, name := range f.TunnelServices {
		if !strings.EqualFold(name, ourTunnelService) {
			return wgLeaveAndDropMarker, wgReasonInUse
		}
	}
	if len(f.ConfigEntries) > 0 || f.ManagerService || f.PolicyKeyHasValues || f.DeployMarker {
		return wgLeaveAndDropMarker, wgReasonInUse
	}
	return wgRemove, wgReasonRemove
}

type wgUninstallResult int

const (
	wgUninstallKeep    wgUninstallResult = iota // nothing is known to have changed: keep the marker
	wgUninstallRemoved                          // Windows no longer lists it: drop the marker
	wgUninstallGone                             // Windows never knew the product: drop the marker, claim nothing
)

// wireGuardUninstallOutcome reads msiexec's answer to `/x {ProductCode}`.
//
// Success is believed only when the Uninstall entry is gone as well: an exit code is what
// the installer says, the entry is what Windows holds. 3010 means removed with a restart
// owed, and the program file may stay on disk until that restart, which is why the entry
// and not the file is the proof. 1618 is another installation running at this moment.
func wireGuardUninstallOutcome(exit int, timedOut, entryGone bool) (wgUninstallResult, string) {
	if timedOut {
		return wgUninstallKeep, wgReasonUninstallTimeout
	}
	switch exit {
	case 0, 3010:
		if entryGone {
			return wgUninstallRemoved, wgReasonRemoved
		}
		return wgUninstallKeep, wgReasonUninstallFailed
	case 1605:
		return wgUninstallGone, wgReasonAlreadyGone
	case 1618:
		return wgUninstallKeep, wgReasonUninstallBusy
	}
	return wgUninstallKeep, wgReasonUninstallFailed
}

// wgOutcome is what the end of a session did about WireGuard, for the closing text.
type wgOutcome struct {
	Removed    bool   // we uninstalled it just now
	Installed  bool   // wireguard.exe is on this PC as we leave
	MarkerSeen bool   // our marker was there when we looked: this WireGuard was ours
	TunnelGone bool   // our tunnel service and both copies of its config are gone
	Reason     string // see the wgReason constants
}

// How long the closing sentence stays on screen before the window closes itself. The window
// always closes: a technician can end a session with nobody at the PC, and a window left open
// there holds the single-instance mutex and blocks the next session.
const (
	closeAfterClean = 10 // everything of ours is gone
	closeAfterLeft  = 30 // something stayed, or the teardown is not complete
)

// closingText is the last thing the customer reads, and how many seconds they get to read it.
//
// "Everything has been removed" is said only when it is true. finished is false when setup
// was still running when we gave up waiting for it. oursLeft is true when the WireGuard that
// stays is one this tool installed.
//
// Whenever WireGuard stays, the last sentence is about our tunnel: that no connection of
// ours remains, ONLY when the tunnel is verifiably gone, and otherwise that it is not gone
// yet and that starting the tool again finishes the job (cleanup retries removeTunnel).
func closingText(o wgOutcome, finished, oursLeft bool) (detail string, seconds int) {
	const again = "Start this tool again to finish the cleanup."
	tail := "No connection of ours remains on this PC."
	if !o.TunnelGone {
		tail = "Our tunnel entry could not be removed yet. " + again
	}
	switch {
	case !finished:
		return "Remote access is closed, but part of the setup was still running.\n" + again, closeAfterLeft
	case o.Reason == wgReasonNotElevated:
		return "This window was not started as administrator, so nothing could be removed.\n" +
			"Start this tool again as administrator to finish the cleanup.", closeAfterLeft
	case o.Removed && o.TunnelGone:
		return "Everything has been removed, including WireGuard, which this tool had installed.", closeAfterClean
	case !o.Installed && o.TunnelGone:
		return "Everything has been removed.", closeAfterClean
	case !o.Installed:
		return "Screen sharing has been removed.\n" + tail, closeAfterLeft
	case !oursLeft && o.TunnelGone:
		// A WireGuard that was the customer's all along. Nothing of ours stayed.
		return "Everything this tool added has been removed. WireGuard was already on this PC.\n" + tail, closeAfterClean
	case !oursLeft:
		return "WireGuard was already on this PC and was left as it was.\n" + tail, closeAfterLeft
	}
	body := "WireGuard was left installed because Windows was busy and it could not be removed now."
	switch o.Reason {
	case wgReasonInUse:
		body = "WireGuard was left installed because something else on this PC uses it."
	case wgReasonMarkerExpired, wgReasonReinstalled:
		body = "WireGuard was left installed because it was already on this PC."
	case wgReasonNotOurs:
		body = "WireGuard was left installed: ProxyLink could not confirm that it is safe to remove."
	case wgReasonCouldNotCheck:
		body = "ProxyLink could not confirm that nothing else uses WireGuard, so it was left installed."
	case wgReasonAlreadyGone:
		body = "Windows no longer lists WireGuard as installed, so its files were left where they are."
	case wgReasonOurTunnel:
		body = "WireGuard was left installed."
	}
	return body + "\n" + tail, closeAfterLeft
}

// closingCountdown adds the line that says when the window closes.
func closingCountdown(detail string, seconds int) string {
	unit := "seconds"
	if seconds == 1 {
		unit = "second"
	}
	return fmt.Sprintf("%s\nThis window closes in %d %s.", detail, seconds, unit)
}

// One lost request must not cost the customer the session: by this point WireGuard and the
// screen sharing are up, and "could not notify technician" sends them back to the start.
// Seen once in nine connects on the lab VM (2026-12-02): the request never reached the server.
const (
	readyAttempts   = 3
	readyRetryPause = 2 * time.Second
)

// tellServerReady reports whether the server knows the session is ready.
//
// After a failed try the server is asked, because a request can arrive while its answer is
// lost, and the second try would then be refused (the session is no longer waiting). pause
// runs between tries, on a fresh connection, and returns false when the session was stopped.
func tellServerReady(post func() error, isActive func() bool, pause func() bool) bool {
	for try := 1; ; try++ {
		if post() == nil || isActive() {
			return true
		}
		if try == readyAttempts || !pause() {
			return false
		}
	}
}
