//go:build android && cmfa

package main

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	constant "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/tunnel"
)

const (
	defaultTunMTU = 1500
	minTunMTU     = 1280
	maxTunMTU     = 65535
)

var (
	tunMu     sync.Mutex
	activeTun *sing_tun.Listener

	desiredTunStackMu sync.RWMutex
	desiredTunStack   = constant.TunGvisor
)

func normalizeTunStack(raw string) constant.TUNStack {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "system":
		return constant.TunSystem
	case "mixed":
		return constant.TunMixed
	case "gvisor", "":
		return constant.TunGvisor
	default:
		return constant.TunGvisor
	}
}

func setDesiredTunStack(raw string) {
	stack := normalizeTunStack(raw)
	desiredTunStackMu.Lock()
	desiredTunStack = stack
	desiredTunStackMu.Unlock()
}

func getDesiredTunStack() constant.TUNStack {
	desiredTunStackMu.RLock()
	stack := desiredTunStack
	desiredTunStackMu.RUnlock()
	return stack
}

func attachTun(tunFd int, mtu int) error {
	tunMu.Lock()
	defer tunMu.Unlock()

	if tunFd <= 0 {
		return fmt.Errorf("invalid tunFd: %d", tunFd)
	}

	if !isConfigPrepared() {
		// Kotlin already called detachFd() before invoking nativeAttachTun.
		// Since sing_tun.New will not be called, we own tunFd and must close it here.
		_ = syscall.Close(tunFd)
		return fmt.Errorf("config must be prepared via nativePrepareConfig before nativeAttachTun")
	}

	if mtu <= 0 {
		mtu = defaultTunMTU
	} else if mtu < minTunMTU {
		mtu = minTunMTU
	} else if mtu > maxTunMTU {
		mtu = maxTunMTU
	}

	// Close any existing TUN listener before attaching the new descriptor.
	if activeTun != nil {
		_ = activeTun.Close()
		activeTun = nil
	}

	stack := getDesiredTunStack()
	tunCfg := LC.Tun{
		Enable:              true,
		Device:              "catcloud",
		Stack:               stack,
		DNSHijack:           []string{"any:53", "tcp://any:53"},
		AutoRoute:           false,
		AutoDetectInterface: false,
		Inet4Address:        []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address:        []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		MTU:                 uint32(mtu),
		FileDescriptor:      tunFd,
	}

	// Security & FD-ownership invariant:
	// - tunFd MUST come strictly from Android VpnService.Builder.establish().detachFd()
	//   inside same-UID CatCloudVpnService (after tunFd > 0, configPrepared, and clamped MTU checks).
	//   NEVER pass unvalidated external parameters or arbitrary file descriptors directly to sing_tun.New.
	// - Ownership of tunFd transfers to sing_tun.New (which wraps it in os.NewFile and
	//   closes it inside its own defer l.Close() if stack startup fails). Do not add a
	//   duplicate defer syscall.Close(tunFd) here to prevent double-close / fdsan SIGABRT.
	listener, err := sing_tun.New(tunCfg, tunnel.Tunnel)
	if err != nil {
		emitCoreLog(androidLogError, "error", fmt.Sprintf("[TUN] sing_tun.New failed (stack=%s mtu=%d): %v", stack.String(), mtu, err))
		return fmt.Errorf("sing_tun.New failed: %w", err)
	}

	activeTun = listener
	emitCoreLog(androidLogInfo, "info", fmt.Sprintf("[TUN] attached stack=%s mtu=%d inet4=172.19.0.1/30 inet6=fdfe:dcba:9876::1/126", stack.String(), mtu))
	return nil
}

func stopTun() {
	tunMu.Lock()
	defer tunMu.Unlock()

	if activeTun != nil {
		_ = activeTun.Close()
		activeTun = nil
	}
}
