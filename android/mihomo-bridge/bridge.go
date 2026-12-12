//go:build android && cmfa

package main

/*
#cgo android LDFLAGS: -llog
#include <stdlib.h>
#include "catcloud_jni.h"
*/
import "C"

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	constant "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type socketProtectFunc func(fd int) bool

const (
	androidLogDebug = 3
	androidLogInfo  = 4
	androidLogWarn  = 5
	androidLogError = 6

	coreLogMaxSlotBytes    int64 = 256 * 1024
	coreLogMaxPayloadBytes int   = 2048
)

var (
	bridgeMu sync.Mutex

	// Permanently referenced by dialer.DefaultSocketHook; swapped atomically so
	// dialer.DefaultSocketHook is never mutated to nil at runtime (CMFA #852).
	activeProtectFn atomic.Pointer[socketProtectFunc]

	configPrepared atomic.Bool

	controllerStarted    bool
	lastControllerAddr   string
	lastControllerSecret string

	coreLogSubOnce sync.Once
	coreLogDir     atomic.Value
	coreLogLoc     atomic.Pointer[time.Location]
	coreLogFileCh  = make(chan string, 256)

	tunIPv6Addr1 = netip.MustParseAddr("fdfe:dcba:9876::1")
	tunIPv6Addr2 = netip.MustParseAddr("fdfe:dcba:9876::2")

	coreLogNewlineReplacer = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	coreLogBearerRe        = regexp.MustCompile(`(?i)(Bearer\s+)[^\s"',;&]+`)
	coreLogSecretKVRe      = regexp.MustCompile(`(?i)((?:password|secret|token|uuid|auth-str|obfs-password|private-key|sub|subscribe|key|auth|pwd)\s*[:=]\s*["']?)([^"',\s}&]+)`)
	coreLogKeyFragRe       = regexp.MustCompile(`(#(?:[^\s]*&)?k=)[^\s&#"']+`)
	coreLogMmrelayRe       = regexp.MustCompile(`(?i)mmrelay://v1/[^\s"'&]+`)
	coreLogProxyURIRe      = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|wireguard|wg|socks5|socks)://[^\s"']+`)
	coreLogURLUserInfoRe   = regexp.MustCompile(`(?i)(https?://)([^\s/@"']+:[^\s/@"']+@)`)
	coreLogBareUUIDRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	coreLogIPv4Re          = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
)

func isAllowedDiagnosticIPv4(ip string) bool {
	return ip == "127.0.0.1" ||
		ip == "0.0.0.0" ||
		strings.HasPrefix(ip, "172.19.0.") ||
		strings.HasPrefix(ip, "192.168.") ||
		strings.HasPrefix(ip, "10.")
}

func isAllowedDiagnosticIPv6(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.WithZone("")
	if a.Is4In6() {
		return isAllowedDiagnosticIPv4(a.Unmap().String())
	}
	if !a.Is6() {
		return false
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return true
	}
	return a == tunIPv6Addr1 || a == tunIPv6Addr2
}

func isASCIIHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isASCIIAlphaNumByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIPv6AddrBodyByte(b byte) bool {
	return isASCIIHexByte(b) || b == ':' || b == '.'
}

func isIPv6ZoneByte(b byte) bool {
	return isASCIIAlphaNumByte(b) || b == '_' || b == '-' || b == '.'
}

func parseIPv6WithOptionalZone(raw string) (netip.Addr, bool) {
	addrPart := raw
	if pctIdx := strings.IndexByte(raw, '%'); pctIdx >= 0 {
		addrPart = raw[:pctIdx]
		zonePart := raw[pctIdx+1:]
		if zonePart == "" || len(zonePart) > 32 {
			return netip.Addr{}, false
		}
		for i := 0; i < len(zonePart); i++ {
			if !isIPv6ZoneByte(zonePart[i]) {
				return netip.Addr{}, false
			}
		}
	}
	if len(addrPart) < 2 || len(addrPart) > 45 || !strings.ContainsRune(addrPart, ':') {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(addrPart)
	if err != nil || !addr.Is6() {
		return netip.Addr{}, false
	}
	return addr, true
}

func tryMatchUnbracketedIPv6(s string, i, candEnd, origBodyEnd int) (netip.Addr, string, int, bool) {
	n := len(s)
	if candEnd-i < 2 || !strings.ContainsRune(s[i:candEnd], ':') {
		return netip.Addr{}, "", 0, false
	}
	addr, err := netip.ParseAddr(s[i:candEnd])
	if err != nil || !addr.Is6() {
		return netip.Addr{}, "", 0, false
	}

	afterAddr := candEnd
	prefixStr := ""
	afterPrefix := afterAddr

	if candEnd == origBodyEnd {
		// Optional `%zone`
		if afterAddr < n && s[afterAddr] == '%' {
			zStart := afterAddr + 1
			zEnd := zStart
			for zEnd < n && isIPv6ZoneByte(s[zEnd]) {
				zEnd++
			}
			if zEnd > zStart {
				afterAddr = zEnd
			}
		}
		// Optional `/prefix` (0..128)
		afterPrefix = afterAddr
		if afterAddr < n && s[afterAddr] == '/' {
			pStart := afterAddr + 1
			pEnd := pStart
			for pEnd < n && s[pEnd] >= '0' && s[pEnd] <= '9' && pEnd-pStart < 3 {
				pEnd++
			}
			if pEnd > pStart {
				if pVal, pErr := strconv.Atoi(s[pStart:pEnd]); pErr == nil && pVal >= 0 && pVal <= 128 {
					if pEnd == n || (!isASCIIAlphaNumByte(s[pEnd]) && s[pEnd] != '_' && s[pEnd] != '.') {
						prefixStr = s[afterAddr:pEnd]
						afterPrefix = pEnd
					}
				}
			}
		}
	}

	nextOK := afterPrefix == n || (!isASCIIAlphaNumByte(s[afterPrefix]) && s[afterPrefix] != '_')
	if !nextOK {
		return netip.Addr{}, "", 0, false
	}
	return addr, prefixStr, afterPrefix, true
}

func sanitizePublicIPv6(s string) string {
	if !strings.ContainsRune(s, ':') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	n := len(s)
	i := 0
	for i < n {
		// 1. Bracketed IPv6 literal: `[2001:db8::1]:443`, `[2001:db8::1%eth0]`
		if s[i] == '[' {
			closeIdx := -1
			limit := i + 80
			if limit > n {
				limit = n
			}
			for j := i + 1; j < limit; j++ {
				if s[j] == ']' {
					closeIdx = j
					break
				}
				if s[j] == '[' || s[j] == ' ' || s[j] == '\t' {
					break
				}
			}
			if closeIdx > i+2 {
				inner := s[i+1 : closeIdx]
				if addr, ok := parseIPv6WithOptionalZone(inner); ok {
					if isAllowedDiagnosticIPv6(addr) {
						out.WriteString(s[i : closeIdx+1])
					} else {
						out.WriteString("[<IPv6>]")
					}
					i = closeIdx + 1
					continue
				}
			}
			out.WriteByte(s[i])
			i++
			continue
		}

		// 2. Unbracketed IPv6 literal (with optional `%zone` and `/prefix`)
		if isASCIIHexByte(s[i]) || s[i] == ':' {
			prevOK := i == 0 || (!isASCIIAlphaNumByte(s[i-1]) && s[i-1] != '_' && s[i-1] != '.')
			// When preceded by `:`, scan left over the adjacent identifier (alnum + `_`):
			// allow matching if it contains any non-hex char (log key such as `src:`, `remote:`,
			// `node:`, `ipv6:`, `v6:`, `failed:`, `addr:`, `host:`), and suppress only for `::`
			// or pure-hex chains (MAC `aa:bb:...`, timestamp `12:34:56`, prior IPv6 hextets).
			if prevOK && i > 0 && s[i-1] == ':' {
				if i >= 2 && s[i-2] == ':' {
					prevOK = false
				} else if i >= 2 && (isASCIIAlphaNumByte(s[i-2]) || s[i-2] == '_') {
					tokStart := i - 1
					hasNonHex := false
					for tokStart > 0 && (isASCIIAlphaNumByte(s[tokStart-1]) || s[tokStart-1] == '_') {
						tokStart--
						if !isASCIIHexByte(s[tokStart]) {
							hasNonHex = true
						}
					}
					if !hasNonHex {
						prevOK = false
					}
				}
			}
			if prevOK {
				j := i
				for j < n && isIPv6AddrBodyByte(s[j]) {
					j++
				}
				bodyEnd := j
				for bodyEnd > i && s[bodyEnd-1] == '.' {
					bodyEnd--
				}
				if bodyEnd-i >= 2 && strings.ContainsRune(s[i:bodyEnd], ':') {
					addr, prefixStr, afterPrefix, matched := tryMatchUnbracketedIPv6(s, i, bodyEnd, bodyEnd)
					// Strip trailing log punctuation colon such as `dial 2001:db8::1: i/o timeout`
					// or `prefix 2001:db8::: failed`.
					baseEnd := bodyEnd
					if !matched && baseEnd-i >= 3 && s[baseEnd-1] == ':' {
						baseEnd--
						addr, prefixStr, afterPrefix, matched = tryMatchUnbracketedIPv6(s, i, baseEnd, bodyEnd)
					}
					// Backtrack at most once across the final `:` to preserve trailing `:word`
					// (e.g. `2001:0db8::1:error`, `2001:db8::1:eof`) or unbracketed 9-segment `:port`
					// (e.g. `2001:db8:85a3:0:0:8a2e:370:7334:443`).
					if !matched {
						if lastColon := strings.LastIndexByte(s[i:baseEnd], ':'); lastColon > 0 {
							cutEnd := i + lastColon
							for cutEnd > i && s[cutEnd-1] == '.' {
								cutEnd--
							}
							addr, prefixStr, afterPrefix, matched = tryMatchUnbracketedIPv6(s, i, cutEnd, bodyEnd)
						}
					}
					if matched {
						if isAllowedDiagnosticIPv6(addr) {
							out.WriteString(s[i:afterPrefix])
						} else {
							out.WriteString("<IPv6>")
							out.WriteString(prefixStr)
						}
						i = afterPrefix
						continue
					}
				}
			}
		}

		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func formatFixedZoneName(offsetSec int) string {
	sign := "+"
	abs := offsetSec
	if abs < 0 {
		sign = "-"
		abs = -abs
	}
	h := abs / 3600
	m := (abs % 3600) / 60
	if m == 0 {
		return fmt.Sprintf("UTC%s%d", sign, h)
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, h, m)
}

func refreshCoreLogTimezone() {
	offset := int(C.catcloud_local_tz_offset_sec())
	if offset < -43200 {
		offset = -43200
	} else if offset > 50400 {
		offset = 50400
	}
	loc := time.FixedZone(formatFixedZoneName(offset), offset)
	coreLogLoc.Store(loc)
}

func currentCoreLogLocation() *time.Location {
	if loc := coreLogLoc.Load(); loc != nil {
		return loc
	}
	return time.UTC
}

func mapMihomoLogPriority(lv log.LogLevel) int {
	switch lv {
	case log.DEBUG:
		return androidLogDebug
	case log.INFO:
		return androidLogInfo
	case log.WARNING:
		return androidLogWarn
	case log.ERROR:
		return androidLogError
	default:
		return androidLogInfo
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func sanitizeCoreLogPayload(raw string) string {
	s := strings.TrimSpace(coreLogNewlineReplacer.Replace(raw))
	if s == "" {
		return ""
	}
	s = coreLogBearerRe.ReplaceAllString(s, "${1}<REDACTED>")
	s = coreLogSecretKVRe.ReplaceAllString(s, "${1}<REDACTED>")
	s = coreLogKeyFragRe.ReplaceAllString(s, "${1}<REDACTED>")
	s = coreLogMmrelayRe.ReplaceAllString(s, "mmrelay://v1/<REDACTED>")
	s = coreLogProxyURIRe.ReplaceAllString(s, "${1}://<REDACTED>")
	s = coreLogURLUserInfoRe.ReplaceAllString(s, "${1}<REDACTED>@")
	s = coreLogBareUUIDRe.ReplaceAllString(s, "<UUID>")
	s = sanitizePublicIPv6(s)
	s = coreLogIPv4Re.ReplaceAllStringFunc(s, func(ip string) string {
		if isAllowedDiagnosticIPv4(ip) {
			return ip
		}
		return "<IP>"
	})
	return truncateUTF8(s, coreLogMaxPayloadBytes)
}

func appendCoreLogLine(logDir, line string) {
	defer func() {
		_ = recover()
	}()
	if logDir == "" || line == "" {
		return
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return
	}
	slot0 := filepath.Join(logDir, "catcloud-core.0.txt")
	slot1 := filepath.Join(logDir, "catcloud-core.1.txt")
	if info, err := os.Stat(slot0); err == nil && info.Size()+int64(len(line)) > coreLogMaxSlotBytes {
		_ = os.Remove(slot1)
		_ = os.Rename(slot0, slot1)
	}
	f, err := os.OpenFile(slot0, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func emitCoreLog(prio int, levelName, rawPayload string) {
	sanitized := sanitizeCoreLogPayload(rawPayload)
	if sanitized == "" {
		return
	}

	cMsg := C.CString(sanitized)
	C.catcloud_android_log_write(C.int(prio), cMsg)
	C.free(unsafe.Pointer(cMsg))

	nowStr := time.Now().In(currentCoreLogLocation()).Format("2006-01-02 15:04:05.000")
	line := fmt.Sprintf("[%s][CORE] [%s] %s\n", nowStr, levelName, sanitized)
	select {
	case coreLogFileCh <- line:
	default:
		// Never block log.Subscribe() consumption under disk I/O backpressure.
	}
}

func safeEmitCoreLog(prio int, levelName, rawPayload string) {
	defer func() {
		_ = recover()
	}()
	emitCoreLog(prio, levelName, rawPayload)
}

func startCoreLogBridge(homeDir string) {
	cleanHome := filepath.Clean(homeDir)
	logDir := filepath.Join(filepath.Dir(cleanHome), "logs")
	coreLogDir.Store(logDir)

	coreLogSubOnce.Do(func() {
		go func() {
			for line := range coreLogFileCh {
				dir, _ := coreLogDir.Load().(string)
				appendCoreLogLine(dir, line)
			}
		}()

		sub := log.Subscribe()
		go func() {
			defer func() {
				_ = recover()
				log.UnSubscribe(sub)
			}()
			for event := range sub {
				if event.LogLevel == log.SILENT || event.LogLevel < log.Level() {
					continue
				}
				safeEmitCoreLog(mapMihomoLogPriority(event.LogLevel), event.LogLevel.String(), event.Payload)
			}
		}()
	})
}

func init() {
	refreshCoreLogTimezone()
	dialer.DefaultSocketHook = catcloudSocketHook
	route.SetEmbedMode(true)
}

func catcloudSocketHook(network, address string, conn syscall.RawConn) error {
	fnPtr := activeProtectFn.Load()
	if fnPtr == nil || *fnPtr == nil {
		return nil
	}
	protect := *fnPtr
	var protectErr error
	ctrlErr := conn.Control(func(fd uintptr) {
		if !protect(int(fd)) {
			protectErr = fmt.Errorf("VpnService.protect(%d) rejected for %s %s", fd, network, address)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return protectErr
}

func isConfigPrepared() bool {
	return configPrepared.Load()
}

func normalizeLoopbackControllerAddr(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("controllerAddr is empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid controllerAddr %q: %w", trimmed, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid controller port %q", portStr)
	}
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost":
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
	default:
		return "", fmt.Errorf("controllerAddr must bind loopback 127.0.0.1, got %q", host)
	}
}

func waitLoopbackListening(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("tcp", addr, 40*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("controller failed to listen on %s: %w", addr, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func waitLoopbackClosed(addr string, timeout time.Duration) {
	if addr == "" {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 25*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(10 * time.Millisecond)
	}
}

func hardenAndroidConfig(cfg *config.Config, controllerAddr, controllerSecret string) {
	// Never let executor.ApplyConfig spawn its own TUN listener; Android VpnService
	// owns the detached TUN fd and hands it exclusively to nativeAttachTun.
	cfg.General.Tun.Enable = false
	cfg.General.GeoAutoUpdate = false
	cfg.General.FindProcessMode = process.FindProcessOff

	if cfg.IPTables != nil {
		cfg.IPTables.Enable = false
	}
	if cfg.Controller != nil {
		if controllerAddr != "" {
			cfg.Controller.ExternalController = controllerAddr
			cfg.Controller.Secret = controllerSecret
		}
		cfg.Controller.ExternalControllerTLS = ""
		cfg.Controller.ExternalControllerUnix = ""
		cfg.Controller.ExternalControllerPipe = ""
		cfg.Controller.ExternalUI = ""
		cfg.Controller.ExternalUIURL = ""
		cfg.Controller.ExternalDohServer = ""
	}
}

func closeAllTrackedConnections() {
	if statistic.DefaultManager == nil {
		return
	}
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
}

func stopControllerLocked() {
	if !controllerStarted {
		return
	}
	prevAddr := lastControllerAddr
	controllerStarted = false
	lastControllerAddr = ""
	lastControllerSecret = ""
	route.ReCreateServer(&route.Config{})
	waitLoopbackClosed(prevAddr, 500*time.Millisecond)
}

func isTunLoopbackDNSAddr(addr string) bool {
	return addr == "172.19.0.1" || addr == "172.19.0.2" ||
		addr == "fdfe:dcba:9876::1" || addr == "fdfe:dcba:9876::2"
}

func parseSystemDNSCSV(dnsCsv string) []string {
	parts := strings.FieldsFunc(dnsCsv, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		var normalized string
		if host, port, err := net.SplitHostPort(token); err == nil && host != "" && port != "" {
			if ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]")); ipErr == nil {
				unmapped := ip.Unmap()
				if isTunLoopbackDNSAddr(unmapped.String()) {
					continue
				}
				normalized = net.JoinHostPort(unmapped.String(), port)
			} else {
				normalized = net.JoinHostPort(host, port)
			}
		} else {
			bare := strings.Trim(token, "[]")
			ip, ipErr := netip.ParseAddr(bare)
			if ipErr != nil {
				continue
			}
			unmapped := ip.Unmap()
			if isTunLoopbackDNSAddr(unmapped.String()) {
				continue
			}
			// dns/client.go newClient expects host:port for net.SplitHostPort.
			normalized = net.JoinHostPort(unmapped.String(), "53")
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

//export catcloud_go_init
func catcloud_go_init(homeDir *C.char) *C.char {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()

	dir := strings.TrimSpace(C.GoString(homeDir))
	if dir == "" {
		return C.CString("homeDir is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return C.CString(fmt.Sprintf("create homeDir failed: %v", err))
	}

	constant.SetHomeDir(dir)
	constant.SetConfig(filepath.Join(dir, "runtime_config.yaml"))
	applyDefaultMemoryPolicy()
	refreshCoreLogTimezone()
	startCoreLogBridge(dir)

	var protect socketProtectFunc = func(fd int) bool {
		return C.catcloud_protect_socket(C.int(fd)) != 0
	}
	activeProtectFn.Store(&protect)
	return nil
}

//export catcloud_go_set_memory_limit
func catcloud_go_set_memory_limit(limitBytes C.longlong, gcPercent C.int) {
	setMemoryLimit(int64(limitBytes), int(gcPercent))
}

//export catcloud_go_prepare_config
func catcloud_go_prepare_config(configYaml *C.char, controllerAddr *C.char, controllerSecret *C.char) *C.char {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	refreshCoreLogTimezone()

	yamlText := C.GoString(configYaml)
	if strings.TrimSpace(yamlText) == "" {
		return C.CString("configYaml is empty")
	}

	normalizedAddr, err := normalizeLoopbackControllerAddr(C.GoString(controllerAddr))
	if err != nil {
		return C.CString(err.Error())
	}
	secret := C.GoString(controllerSecret)

	cfg, err := executor.ParseWithBytes([]byte(yamlText))
	if err != nil {
		return C.CString(fmt.Sprintf("parse config failed: %v", err))
	}
	hardenAndroidConfig(cfg, normalizedAddr, secret)

	executor.ApplyConfig(cfg, true)

	needRestartController := !controllerStarted || lastControllerAddr != normalizedAddr || lastControllerSecret != secret
	if needRestartController {
		samePortNewSecret := controllerStarted && lastControllerAddr == normalizedAddr
		routeCfg := &route.Config{
			Addr:    normalizedAddr,
			Secret:  secret,
			IsDebug: cfg.General.LogLevel == log.DEBUG,
		}
		if cfg.Controller != nil {
			routeCfg.Cors = route.Cors{
				AllowOrigins:        cfg.Controller.Cors.AllowOrigins,
				AllowPrivateNetwork: cfg.Controller.Cors.AllowPrivateNetwork,
			}
		}
		route.ReCreateServer(routeCfg)
		if samePortNewSecret {
			// Give async start() a brief window to close old httpServer before probing.
			time.Sleep(25 * time.Millisecond)
		}
		if err := waitLoopbackListening(normalizedAddr, 800*time.Millisecond); err != nil {
			controllerStarted = false
			lastControllerAddr = ""
			lastControllerSecret = ""
			return C.CString(err.Error())
		}
		controllerStarted = true
		lastControllerAddr = normalizedAddr
		lastControllerSecret = secret
	}

	configPrepared.Store(true)
	scheduleDelayedFreeOSMemory(2 * time.Second)
	return nil
}

//export catcloud_go_attach_tun
func catcloud_go_attach_tun(tunFd C.int, mtu C.int) *C.char {
	if err := attachTun(int(tunFd), int(mtu)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export catcloud_go_reload_config
func catcloud_go_reload_config(configYaml *C.char) *C.char {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	refreshCoreLogTimezone()

	yamlText := C.GoString(configYaml)
	if strings.TrimSpace(yamlText) == "" {
		return C.CString("configYaml is empty")
	}

	cfg, err := executor.ParseWithBytes([]byte(yamlText))
	if err != nil {
		return C.CString(fmt.Sprintf("parse reload config failed: %v", err))
	}
	hardenAndroidConfig(cfg, "", "")

	executor.ApplyConfig(cfg, true)
	configPrepared.Store(true)
	scheduleDelayedFreeOSMemory(2 * time.Second)
	return nil
}

//export catcloud_go_stop_tun
func catcloud_go_stop_tun() {
	stopTun()

	bridgeMu.Lock()
	stopControllerLocked()
	bridgeMu.Unlock()

	closeAllTrackedConnections()
	resolver.ResetConnection()
	triggerForceGcAsync()
}

//export catcloud_go_update_system_dns
func catcloud_go_update_system_dns(dnsCsv *C.char) {
	servers := parseSystemDNSCSV(C.GoString(dnsCsv))
	dns.UpdateSystemDNS(servers)
	dns.FlushCacheWithDefaultResolver()
}

//export catcloud_go_reset_network
func catcloud_go_reset_network() {
	iface.FlushCache()
	resolver.ClearCache()
	resolver.ResetConnection()
	closeAllTrackedConnections()
}

//export catcloud_go_force_gc
func catcloud_go_force_gc() {
	triggerForceGcAsync()
}

//export catcloud_go_set_tun_stack
func catcloud_go_set_tun_stack(stack *C.char) {
	setDesiredTunStack(C.GoString(stack))
}

func main() {}
