//go:build windows

// Removing the WireGuard this tool installed: the Windows half.
//
// Everything here either reads a fact off the machine or carries out what
// decideWireGuardRemoval (trust.go) decided. No rule lives in this file. A read that fails
// is reported as a failure and never as "nothing there", because the decision treats
// "could not ask" as a reason to leave WireGuard alone.

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	wireguardDir = `C:\Program Files\WireGuard`

	// Our own key, and NOT under HKLM\SOFTWARE\ProxyLink: the Windows deploy scripts read
	// that key as "ProxyLink has been on this PC before" and decide ownership from it.
	wgMarkerKey = `SOFTWARE\ProxyLinkSupport`

	deployMarkerKey  = `SOFTWARE\ProxyLink`
	wgPolicyKey      = `SOFTWARE\WireGuard`
	uninstallKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	servicesKey      = `SYSTEM\CurrentControlSet\Services`
	wgManagerService = "WireGuardManager"

	singleInstanceName = `Global\ProxyLinkSupportSession`

	wgUninstallTimeout = 3 * time.Minute
)

var wgConfigDir = filepath.Join(wireguardDir, "Data", "Configurations")

// Held for the life of the process and never closed: Windows releases it when we exit,
// however we exit.
var singleInstance windows.Handle

// takeSingleInstance reports whether this is the only copy of the tool on the PC.
//
// "Access denied" counts as "already running": it means the name exists and belongs to a
// copy started by somebody else on this PC. Any other failure lets the tool run, because a
// PC that cannot create a mutex must still be able to get support.
//
// TODO: any program on the PC can create this name first and so keep the tool from starting
// (it gains nothing else by it). Telling a real second copy from a squatter needs the mutex
// to carry an owner we can check. Not in this change.
func takeSingleInstance() bool {
	name, err := windows.UTF16PtrFromString(singleInstanceName)
	if err != nil {
		return true
	}
	h, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return false
	}
	singleInstance = h
	return true
}

// ── the Uninstall entry ──────────────────────────────────────────────────────────

// findWireGuardEntries returns every Uninstall entry that is WireGuard's own installer:
// DisplayName exactly "WireGuard", Publisher exactly "WireGuard LLC". Both registry views
// are read, so a second WireGuard in the 32-bit view makes the answer "more than one" and
// not "one".
func findWireGuardEntries() ([]wgEntry, error) {
	var found []wgEntry
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.ENUMERATE_SUB_KEYS|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names, err := root.ReadSubKeyNames(-1)
		root.Close()
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey+`\`+name, registry.QUERY_VALUE|view)
			if errors.Is(err, registry.ErrNotExist) {
				continue // removed while we were reading the list
			}
			if err != nil {
				return nil, err
			}
			display, _, _ := k.GetStringValue("DisplayName")
			publisher, _, _ := k.GetStringValue("Publisher")
			if display == "WireGuard" && publisher == "WireGuard LLC" {
				source, _, _ := k.GetStringValue("InstallSource")
				date, _, _ := k.GetStringValue("InstallDate")
				found = append(found, wgEntry{
					Code: name, InstallSource: source, InstallDate: date,
					View32: view == registry.WOW64_32KEY,
				})
			}
			k.Close()
		}
	}
	return found, nil
}

// theWireGuardEntry is the one unambiguous entry on this PC right now. The rule is
// theWireGuardEntryOf, in trust.go.
func theWireGuardEntry() (wgEntry, bool, error) {
	entries, err := findWireGuardEntries()
	if err != nil {
		return wgEntry{}, false, err
	}
	entry, ok := theWireGuardEntryOf(entries)
	return entry, ok, nil
}

// folderCreated is when Windows says the folder was created. A reinstall into a folder that
// was removed in between gives a new time, which is one of the ways a WireGuard that is no
// longer ours is told from the one we installed.
func folderCreated(path string) (time.Time, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return time.Time{}, err
	}
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok || !fi.IsDir() {
		return time.Time{}, errors.New("not a folder")
	}
	return time.Unix(0, d.CreationTime.Nanoseconds()).UTC(), nil
}

// ── the marker ───────────────────────────────────────────────────────────────────

// writeWireGuardMarker records that the WireGuard now on this PC was installed by this tool,
// with enough about it to recognise later whether it is still the same install.
//
// Best-effort, and silent when it cannot be sure which entry is ours: no marker means
// WireGuard stays for good, which is what every build before this one did. before is what
// Windows listed before our installer ran; the rule is wgMarkerEntry, in trust.go.
//
// TODO: a kill during our own install leaves WireGuard with no marker, so it stays. A
// "pending install" value written before msiexec starts, and looked at by recovery, would
// close that. Not in this change: it needs its own rule for telling our half-finished
// install from one somebody else started in the same minute.
func writeWireGuardMarker(before []wgEntry) {
	after, err := findWireGuardEntries()
	if err != nil {
		return
	}
	entry, ok := wgMarkerEntry(before, after)
	if !ok {
		return
	}
	created, err := folderCreated(wireguardDir)
	if err != nil {
		return
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, wgMarkerKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer k.Close()
	failed := false
	set := func(name, value string) {
		if k.SetStringValue(name, value) != nil {
			failed = true
		}
	}
	set("ProductCode", entry.Code)
	set("InstallSource", entry.InstallSource)
	set("InstallDate", entry.InstallDate)
	set("FolderCreated", created.Format(time.RFC3339Nano))
	set("MsiSHA256", manifest.WireGuardMSI.SHA256)
	set("WrittenAt", time.Now().UTC().Format(time.RFC3339))
	// Last, and it is what makes the marker count: a marker cut short before this line is
	// read as no marker.
	if !failed && k.SetDWordValue("WireGuardInstalledByUs", 1) != nil {
		failed = true
	}
	if failed {
		registry.DeleteKey(registry.LOCAL_MACHINE, wgMarkerKey)
	}
}

func readWireGuardMarker() (wgMarker, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, wgMarkerKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return wgMarker{}, nil
	}
	if err != nil {
		return wgMarker{}, err
	}
	defer k.Close()
	if v, _, err := k.GetIntegerValue("WireGuardInstalledByUs"); err != nil || v != 1 {
		return wgMarker{}, nil
	}
	m := wgMarker{Present: true}
	m.ProductCode, _, _ = k.GetStringValue("ProductCode")
	m.InstallSource, _, _ = k.GetStringValue("InstallSource")
	m.InstallDate, _, _ = k.GetStringValue("InstallDate")
	// A date that does not parse stays zero, and the decision reads zero as "cannot be
	// known", never as "matches".
	if raw, _, err := k.GetStringValue("FolderCreated"); err == nil {
		m.FolderCreated, _ = time.Parse(time.RFC3339Nano, raw)
	}
	if raw, _, err := k.GetStringValue("WrittenAt"); err == nil {
		m.WrittenAt, _ = time.Parse(time.RFC3339, raw)
	}
	return m, nil
}

// deleteWireGuardMarker removes our key. It holds nothing but the marker.
func deleteWireGuardMarker() {
	registry.DeleteKey(registry.LOCAL_MACHINE, wgMarkerKey)
}

// ── what else is on the machine ──────────────────────────────────────────────────

// wireGuardServices lists every WireGuard tunnel service and says whether the manager
// service exists. Asked two ways and joined: the service manager, and the Services key in
// the registry, where a service that is marked for deletion but not yet gone still shows.
func wireGuardServices() (tunnels []string, manager bool, err error) {
	var names []string

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, false, err
	}
	fromRegistry, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return nil, false, err
	}
	names = append(names, fromRegistry...)

	m, err := mgr.Connect()
	if err != nil {
		return nil, false, err
	}
	fromManager, err := m.ListServices()
	m.Disconnect()
	if err != nil {
		return nil, false, err
	}
	names = append(names, fromManager...)

	seen := map[string]bool{}
	for _, name := range names {
		lower := strings.ToLower(name)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		if strings.HasPrefix(lower, strings.ToLower(wgTunnelServicePrefix)) {
			tunnels = append(tunnels, name)
		}
		if lower == strings.ToLower(wgManagerService) {
			manager = true
		}
	}
	return tunnels, manager, nil
}

// ourTunnelServiceGone: the plsupport tunnel service is in neither list.
func ourTunnelServiceGone() (bool, error) {
	tunnels, _, err := wireGuardServices()
	if err != nil {
		return false, err
	}
	for _, name := range tunnels {
		if strings.EqualFold(name, ourTunnelService) {
			return false, nil
		}
	}
	return true, nil
}

// pathGone is true only when Windows says the path does not exist. "Access denied" is not
// gone.
func pathGone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// ourTunnelGone reports whether removeTunnel worked: the service is gone and so are both
// copies of the config WireGuard keeps. It waits up to d for Windows to finish, and deletes
// nothing itself.
func ourTunnelGone(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		gone, err := ourTunnelServiceGone()
		if err == nil && gone {
			gone = true
			for _, p := range wgLeftovers {
				if !pathGone(p) {
					gone = false
				}
			}
			if gone {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// keyHolds says whether a key under HKLM exists and holds any value or subkey, in either
// registry view (a deploy run from a 32-bit agent writes to the 32-bit view).
func keyHolds(path string) (exists, holds bool, err error) {
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, false, err
		}
		info, err := k.Stat()
		k.Close()
		if err != nil {
			return false, false, err
		}
		exists = true
		if info.ValueCount > 0 || info.SubKeyCount > 0 {
			holds = true
		}
	}
	return exists, holds, nil
}

// gatherWireGuardFacts reads everything the decision looks at.
func gatherWireGuardFacts(marker wgMarker, tunnelGone bool) wgFacts {
	f := wgFacts{
		Marker:        marker,
		Now:           time.Now().UTC(),
		ExeExists:     fileExists(wireguardPath),
		OurTunnelGone: tunnelGone,
	}

	entry, ok, err := theWireGuardEntry()
	if err != nil {
		f.ProbeFailed = true
	}
	if ok && sameProductCode(entry.Code, marker.ProductCode) {
		f.EntryPresent = true
		f.EntryInstallSource = entry.InstallSource
		f.EntryInstallDate = entry.InstallDate
	}

	// A folder whose time cannot be read stays zero, which matches no marker.
	f.FolderCreated, _ = folderCreated(wireguardDir)

	if entries, err := os.ReadDir(wgConfigDir); err == nil {
		for _, e := range entries {
			f.ConfigEntries = append(f.ConfigEntries, e.Name())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		f.ProbeFailed = true
	}

	if f.TunnelServices, f.ManagerService, err = wireGuardServices(); err != nil {
		f.ProbeFailed = true
	}
	if _, holds, err := keyHolds(wgPolicyKey); err != nil {
		f.ProbeFailed = true
	} else {
		f.PolicyKeyHasValues = holds
	}
	if exists, _, err := keyHolds(deployMarkerKey); err != nil {
		f.ProbeFailed = true
	} else {
		f.DeployMarker = exists
	}
	return f
}

// ── the removal ──────────────────────────────────────────────────────────────────

// Recovery and a window closed during recovery can both arrive here. One at a time: the
// second finds the marker gone and does nothing.
var wgRemovalMu sync.Mutex

// removeWireGuardIfOurs uninstalls WireGuard when this tool installed it and nothing else on
// the PC has started to use it, and reports what it did. It is the only place WireGuard is
// ever uninstalled. beforeUninstall is called once, just before the uninstaller starts, so
// the window can say why this is taking a while.
func removeWireGuardIfOurs(beforeUninstall func()) wgOutcome {
	wgRemovalMu.Lock()
	defer wgRemovalMu.Unlock()

	out := wgOutcome{TunnelGone: ourTunnelGone(10 * time.Second)}
	done := func(reason string) wgOutcome {
		out.Reason = reason
		out.Installed = fileExists(wireguardPath)
		return out
	}
	if !isAdmin() {
		return done(wgReasonNotElevated)
	}

	marker, err := readWireGuardMarker()
	if err != nil {
		return done(wgReasonCouldNotCheck)
	}
	out.MarkerSeen = marker.Present

	facts := gatherWireGuardFacts(marker, out.TunnelGone)
	action, reason := decideWireGuardRemoval(facts)
	switch action {
	case wgLeave:
		return done(reason)
	case wgLeaveAndDropMarker:
		deleteWireGuardMarker()
		return done(reason)
	}

	// The product code handed to msiexec is the one Windows holds NOW, read again here and
	// checked again, never the marker's copy of it.
	entry, ok, err := theWireGuardEntry()
	if err != nil || !ok || !sameProductCode(entry.Code, marker.ProductCode) {
		return done(wgReasonCouldNotCheck)
	}
	if beforeUninstall != nil {
		beforeUninstall()
	}
	started := time.Now()
	exit, timedOut := 0, false
	if _, err := runHiddenFor(wgUninstallTimeout, `C:\Windows\System32\msiexec.exe`,
		"/x", entry.Code, "/qn", "/norestart"); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exit = exitErr.ExitCode()
		} else {
			exit = -1
		}
		timedOut = time.Since(started) >= wgUninstallTimeout
	}

	// Verified against what Windows holds, not against the exit code alone.
	entryGone := false
	if entries, err := findWireGuardEntries(); err == nil {
		entryGone = true
		for _, e := range entries {
			if strings.EqualFold(e.Code, entry.Code) {
				entryGone = false
			}
		}
	}

	result, reason := wireGuardUninstallOutcome(exit, timedOut, entryGone)
	switch result {
	case wgUninstallRemoved:
		deleteWireGuardMarker()
		// Only when empty: Remove on a folder that still holds anything fails, and whatever
		// it holds then is not ours to judge. Never recursive.
		os.Remove(wireguardDir)
		out.Removed = true
	case wgUninstallGone:
		deleteWireGuardMarker()
	}
	return done(reason)
}
