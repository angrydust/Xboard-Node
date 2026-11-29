package xray

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	stdnet "net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	appstats "github.com/xtls/xray-core/app/stats"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	xraystats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	hysteriaaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	hysteriaInternet "github.com/xtls/xray-core/transport/internet/hysteria"
	"golang.org/x/time/rate"
)

func newStatsManager(t *testing.T) xraystats.Manager {
	t.Helper()
	mgr, err := appstats.NewManager(context.Background(), &appstats.Config{})
	if err != nil {
		t.Fatalf("stats.NewManager() error = %v", err)
	}
	return mgr
}

func mustRegisterCounter(t *testing.T, mgr xraystats.Manager, name string) xraystats.Counter {
	t.Helper()
	counter, err := mgr.RegisterCounter(name)
	if err != nil {
		t.Fatalf("RegisterCounter(%q) error = %v", name, err)
	}
	return counter
}

func counterName(userID int, direction string) string {
	return fmt.Sprintf("user>>>%s>>>traffic>>>%s", userEmail(userID), direction)
}

func newStatsBackedXray(t *testing.T, users []model.UserSpec, ld *LimitDispatcher) (*Xray, xraystats.Manager) {
	t.Helper()
	mgr := newStatsManager(t)
	inst := new(xrayCore.Instance)
	if err := inst.AddFeature(mgr); err != nil {
		t.Fatalf("Instance.AddFeature(stats) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.cumTraffic = make(map[int][2]int64)
	x.running.Store(true)
	return x, mgr
}

func TestXrayGetUserTrafficUsesBuiltInStatsAndDispatcherState(t *testing.T) {
	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1"},
		{ID: 2, UUID: "uuid-2"},
	}

	ld := newTestDispatcher()
	email1 := userEmail(1)
	email2 := userEmail(2)
	ld.UpdateLimits(map[string]int{email1: 1, email2: 2}, nil, nil)
	ld.mu.Lock()
	ld.limitedIPs[email1] = map[string]int{"1.1.1.1": 1}
	ld.mu.Unlock()
	ref := &atomic.Int64{}
	ref.Store(1)
	ic := &ipCounter{}
	ic.ips.Store("2.2.2.2", ref)
	ld.unlimitedIPs.Store(email2, ic)
	ld.connCount.Store(7)

	x, mgr := newStatsBackedXray(t, users, ld)
	up1 := mustRegisterCounter(t, mgr, counterName(1, "uplink"))
	down1 := mustRegisterCounter(t, mgr, counterName(1, "downlink"))
	up2 := mustRegisterCounter(t, mgr, counterName(2, "uplink"))
	down2 := mustRegisterCounter(t, mgr, counterName(2, "downlink"))
	up1.Add(100)
	down1.Add(200)
	up2.Add(50)
	down2.Add(80)

	traffic, aliveIPs, connCount, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic() error = %v", err)
	}
	if connCount != 7 {
		t.Fatalf("connCount = %d, want 7", connCount)
	}
	if got := traffic[1]; got != [2]int64{100, 200} {
		t.Fatalf("traffic[1] = %v, want [100 200]", got)
	}
	if got := traffic[2]; got != [2]int64{50, 80} {
		t.Fatalf("traffic[2] = %v, want [50 80]", got)
	}
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatal("expected limited-user IP to be reported")
	}
	if !aliveIPs[2]["2.2.2.2"] {
		t.Fatal("expected unlimited-user IP to be reported")
	}

	up1.Add(30)
	down1.Add(40)
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("second GetUserTraffic() error = %v", err)
	}
	if got := traffic[1]; got != [2]int64{130, 240} {
		t.Fatalf("traffic[1] after second poll = %v, want [130 240]", got)
	}
	if got := traffic[2]; got != [2]int64{50, 80} {
		t.Fatalf("traffic[2] after second poll = %v, want [50 80]", got)
	}
}

func TestXrayUpdateDispatcherLimitsPropagatesDeviceMetadata(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	x.limitDispatcher = ld

	users := []model.UserSpec{
		{ID: 7, UUID: "uuid-7", DeviceLimit: 2, SpeedLimit: 12},
		{ID: 9, UUID: "uuid-9", DeviceLimit: 0, SpeedLimit: 0},
	}

	x.updateDispatcherLimits(users)

	if got := ld.deviceLimits[userEmail(7)]; got != 2 {
		t.Fatalf("deviceLimits[email] = %d, want 2", got)
	}
	if got := ld.deviceLimits["uuid-7"]; got != 2 {
		t.Fatalf("deviceLimits[uuid] = %d, want 2", got)
	}
	if _, ok := ld.deviceLimits[userEmail(9)]; ok {
		t.Fatal("unexpected device limit entry for unlimited user")
	}
}

func TestXraySetSpeedLimitFuncUsesPatchedCorePath(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	called := false

	x.SetSpeedLimitFunc(func(string) *rate.Limiter {
		called = true
		return rate.NewLimiter(rate.Limit(1), 1)
	})

	if called {
		t.Fatal("patched xray path should not consult external speed-limit callbacks")
	}

	mu, err := toMemoryUser("vless", &model.NodeSpec{Protocol: "vless"}, model.UserSpec{ID: 1, UUID: "11111111-1111-1111-1111-111111111111", SpeedLimit: 8})
	if err != nil {
		t.Fatalf("toMemoryUser() error = %v", err)
	}
	if mu.Level != 0 {
		t.Fatalf("MemoryUser.Level = %d, want 0", mu.Level)
	}
}


func TestXrayCapabilities(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	caps := x.Capabilities()
	if !caps.PerUserSpeedLimit || !caps.DeviceLimit || !caps.BuiltInTrafficStats || !caps.AliveIPTracking {
		t.Fatalf("unexpected positive xray capabilities: %+v", caps)
	}
	if caps.ForceCloseConnection || caps.ForceCloseUser {
		t.Fatalf("unexpected force-close xray capabilities: %+v", caps)
	}
}


func TestXrayUpdateBandwidthLimitsWritesPatchedCoreFeature(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 8}})
	lim := bm.GetUserLimiter(userEmail(1))
	if lim == nil {
		t.Fatal("expected patched bandwidth feature to receive user limiter")
	}
}


func TestXrayUpdateBandwidthLimitsUsesSpeedLimitFunc(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimit: 8}}
	shared := rate.NewLimiter(7, 7)
	x.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			t.Fatalf("unexpected uuid: %s", uuid)
		}
		return shared
	})
	lim := bm.GetUserLimiter(userEmail(1))
	if lim != shared {
		t.Fatal("expected patched bandwidth feature to consume shared limiter from callback")
	}
}


func TestXrayUpdateBandwidthLimitsFallsBackToUserSpeed(t *testing.T) {
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	x.users = []model.UserSpec{{ID: 2, UUID: "uuid-2", SpeedLimit: 16}}
	x.updateBandwidthLimits(nil)
	if bm.GetUserLimiter(userEmail(2)) == nil {
		t.Fatal("expected fallback limiter derived from user speed")
	}
}


func TestXrayUpdateUsersLimitOnlyRefreshesDispatcherAndBandwidth(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	inst := new(xrayCore.Instance)
	bm := featurebandwidth.New()
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("Instance.AddFeature(bandwidth) error = %v", err)
	}
	x.instance = inst
	x.limitDispatcher = ld
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1, SpeedLimit: 8}}

	added, removed, err := x.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 3, SpeedLimit: 16}})
	if err != nil {
		t.Fatalf("UpdateUsers() error = %v", err)
	}
	if added != 0 || removed != 0 {
		t.Fatalf("UpdateUsers() counts = (%d, %d), want (0, 0)", added, removed)
	}
	if got := ld.deviceLimits[userEmail(1)]; got != 3 {
		t.Fatalf("device limit after refresh = %d, want 3", got)
	}
	if bm.GetUserLimiter(userEmail(1)) == nil {
		t.Fatal("expected bandwidth limiter to be refreshed for unchanged user set")
	}
}

func TestXrayRemoveUsersStopsKernelWhenLastUserRemoved(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = new(xrayCore.Instance)
	ld := newTestDispatcher()
	x.limitDispatcher = ld
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	x.running.Store(true)

	removed, err := x.RemoveUsers([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})
	if err != nil {
		t.Fatalf("RemoveUsers() error = %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if x.IsRunning() {
		t.Fatal("expected xray to stop when last user is removed")
	}
}

func TestToMemoryUser_Shadowsocks2022AndHysteria(t *testing.T) {
	u := model.UserSpec{ID: 3, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"}

	mu128, err := toMemoryUser("shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-128-gcm"}, u)
	if err != nil {
		t.Fatalf("ss2022-128 toMemoryUser() error = %v", err)
	}
	acc128, ok := mu128.Account.(*ss2022.MemoryAccount)
	if !ok || len(acc128.Key) != 16 {
		t.Fatalf("unexpected ss2022-128 account: %+v", mu128.Account)
	}

	mu256, err := toMemoryUser("shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-256-gcm"}, u)
	if err != nil {
		t.Fatalf("ss2022-256 toMemoryUser() error = %v", err)
	}
	acc256, ok := mu256.Account.(*ss2022.MemoryAccount)
	if !ok || len(acc256.Key) != 32 {
		t.Fatalf("unexpected ss2022-256 account: %+v", mu256.Account)
	}

	muXChaCha, err := toMemoryUser("shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "xchacha20-poly1305"}, u)
	if err != nil {
		t.Fatalf("xchacha20 toMemoryUser() error = %v", err)
	}
	accSS, ok := muXChaCha.Account.(*shadowsocks.MemoryAccount)
	if !ok || accSS.CipherType != shadowsocks.CipherType_XCHACHA20_POLY1305 {
		t.Fatalf("unexpected xchacha20 account: %+v", muXChaCha.Account)
	}

	if _, err := toMemoryUser("shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "none"}, u); err == nil {
		t.Fatal("expected unsupported cipher error for shadowsocks none")
	}

	muHy, err := toMemoryUser("hysteria", &model.NodeSpec{Protocol: "hysteria", Version: 2}, u)
	if err != nil {
		t.Fatalf("hysteria toMemoryUser() error = %v", err)
	}
	accHy, ok := muHy.Account.(*hysteriaaccount.MemoryAccount)
	if !ok || accHy.Auth != u.UUID {
		t.Fatalf("unexpected hysteria account: %+v", muHy.Account)
	}
}

func TestMarshalConfig_LoadsInXrayCore(t *testing.T) {
	serverKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 16))
	users := []model.UserSpec{
		{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"},
	}
	specs := []struct {
		name string
		nc   model.NodeSpec
	}{
		{name: "vmess", nc: model.NodeSpec{Protocol: "vmess", ServerPort: 10086, Network: "ws"}},
		{name: "vless-xhttp", nc: model.NodeSpec{Protocol: "vless", ServerPort: 443, Network: "xhttp", NetworkSettings: map[string]any{"path": "/xhttp", "mode": "auto"}}},
		{name: "trojan", nc: model.NodeSpec{Protocol: "trojan", ServerPort: 443, Network: "grpc", TLS: 1}},
		{name: "ss-2022", nc: model.NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "2022-blake3-aes-128-gcm", ServerKey: serverKey}},
		{name: "hysteria2", nc: model.NodeSpec{Protocol: "hysteria", ServerPort: 8443, Version: 2, UpMbps: 100, DownMbps: 100}},
	}
	for _, tc := range specs {
		t.Run(tc.name, func(t *testing.T) {
			data, err := marshalConfig(config.KernelConfig{Type: "xray", LogLevel: "warn"}, &tc.nc, users, kernel.TLSCert{})
			if err != nil {
				t.Fatalf("marshalConfig() error = %v", err)
			}
			pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("serial.LoadJSONConfig() error = %v", err)
			}
			if pbCfg == nil || len(pbCfg.Inbound) != 1 {
				t.Fatalf("unexpected parsed config: %+v", pbCfg)
			}
		})
	}
}

func generateTestCertWithSerial(t *testing.T, serial int64) (kernel.TLSCert, *big.Int) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	sn := big.NewInt(serial)
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []stdnet.IP{stdnet.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey() error = %v", err)
	}
	return kernel.TLSCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}, sn
}

func reservePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp4" || network == "udp" {
		pc, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket() error = %v", err)
		}
		port := pc.LocalAddr().(*stdnet.UDPAddr).Port
		_ = pc.Close()
		return port
	}
	ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	port := ln.Addr().(*stdnet.TCPAddr).Port
	_ = ln.Close()
	return port
}

func authHysteriaHTTP3(t *testing.T, port int, auth string) (int, *big.Int) {
	t.Helper()
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
		},
	}
	defer tr.Close()

	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}
	url := fmt.Sprintf("https://127.0.0.1:%d%s", port, hysteriaInternet.URLPath)
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Host = hysteriaInternet.URLHost
	req.Header.Set(hysteriaInternet.RequestHeaderAuth, auth)
	req.Header.Set(hysteriaInternet.CommonHeaderCCRX, "0")
	req.Header.Set(hysteriaInternet.CommonHeaderPadding, "testpadding")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("hysteria HTTP/3 auth request error = %v", err)
	}
	defer resp.Body.Close()

	var serial *big.Int
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		serial = resp.TLS.PeerCertificates[0].SerialNumber
	}
	return resp.StatusCode, serial
}

func TestXrayHysteriaReloadStopStartAndUUIDRotationRealQUIC(t *testing.T) {
	port := reservePort(t, "udp4")
	cert1, sn1 := generateTestCertWithSerial(t, 101)
	cert2, sn2 := generateTestCertWithSerial(t, 202)
	cert3, sn3 := generateTestCertWithSerial(t, 303)

	nc := &model.NodeSpec{
		Protocol:   "hysteria",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
		Version:    2,
		UpMbps:     50,
		DownMbps:   50,
	}
	users1 := []model.UserSpec{{ID: 1, UUID: "secret-1"}}

	x := New(config.KernelConfig{Type: "xray", LogLevel: "warn"})
	t.Cleanup(x.Stop)

	if err := x.Start(nc, users1, cert1); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	status, sn := authHysteriaHTTP3(t, port, "secret-1")
	if status != hysteriaInternet.StatusAuthOK || sn == nil || sn.Cmp(sn1) != 0 {
		t.Fatalf("initial auth = (%d, %v), want (%d, %v)", status, sn, hysteriaInternet.StatusAuthOK, sn1)
	}

	// Rotate UUID via AddUsers on same user ID.
	if added, err := x.AddUsers([]model.UserSpec{{ID: 1, UUID: "secret-1b"}}); err != nil || added != 1 {
		t.Fatalf("AddUsers(uuid rotate) = (%d, %v), want (1, nil)", added, err)
	}
	if st, _ := authHysteriaHTTP3(t, port, "secret-1"); st == hysteriaInternet.StatusAuthOK {
		t.Fatal("old UUID should be rejected after AddUsers UUID rotation")
	}
	if st, _ := authHysteriaHTTP3(t, port, "secret-1b"); st != hysteriaInternet.StatusAuthOK {
		t.Fatalf("rotated UUID auth status = %d, want %d", st, hysteriaInternet.StatusAuthOK)
	}

	// Simulate an active tracked connection on old instance before Reload().
	// Before the fix, SO_REUSEPORT kept the old UDP socket alive for 5 minutes and split QUIC packets.
	x.mu.Lock()
	x.limitDispatcher.connCount.Add(1)
	x.mu.Unlock()

	users2 := []model.UserSpec{{ID: 1, UUID: "secret-2"}}
	if err := x.Reload(nc, users2, cert2); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}

	// All new QUIC connections must land on the new instance serving cert2 and secret-2.
	for i := 0; i < 6; i++ {
		st, gotSN := authHysteriaHTTP3(t, port, "secret-2")
		if st != hysteriaInternet.StatusAuthOK || gotSN == nil || gotSN.Cmp(sn2) != 0 {
			t.Fatalf("attempt %d after reload = (%d, %v), want (%d, %v)", i, st, gotSN, hysteriaInternet.StatusAuthOK, sn2)
		}
		if stOld, _ := authHysteriaHTTP3(t, port, "secret-1b"); stOld == hysteriaInternet.StatusAuthOK {
			t.Fatalf("attempt %d: stale old secret accepted after reload", i)
		}
	}

	// Stop -> Reload with identical state must actually restart the kernel (was a no-op before).
	x.Stop()
	if x.IsRunning() {
		t.Fatal("expected IsRunning() == false after Stop()")
	}
	if err := x.Reload(nc, users2, cert2); err != nil {
		t.Fatalf("Reload() after Stop() error = %v", err)
	}
	if !x.IsRunning() {
		t.Fatal("expected Reload() after Stop() to restart kernel")
	}
	stRestart, gotSN2 := authHysteriaHTTP3(t, port, "secret-2")
	if stRestart != hysteriaInternet.StatusAuthOK || gotSN2 == nil || gotSN2.Cmp(sn2) != 0 {
		t.Fatalf("auth after Stop->Reload = (%d, %v), want (%d, %v)", stRestart, gotSN2, hysteriaInternet.StatusAuthOK, sn2)
	}

	// Stop -> immediate Start with cert3 must release the old socket synchronously and serve cert3.
	x.Stop()
	if err := x.Start(nc, users2, cert3); err != nil {
		t.Fatalf("Start() after Stop() error = %v", err)
	}
	st3, gotSN3 := authHysteriaHTTP3(t, port, "secret-2")
	if st3 != hysteriaInternet.StatusAuthOK || gotSN3 == nil || gotSN3.Cmp(sn3) != 0 {
		t.Fatalf("auth after Stop->Start = (%d, %v), want (%d, %v)", st3, gotSN3, hysteriaInternet.StatusAuthOK, sn3)
	}
}

func TestXrayUpdateAndAddUsersPropagateErrorsWithoutPoisoningState(t *testing.T) {
	port := reservePort(t, "tcp4")
	nc := &model.NodeSpec{
		Protocol:   "vless",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
		Network:    "tcp",
	}
	validUser := model.UserSpec{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"}
	invalidUser := model.UserSpec{ID: 2, UUID: "invalid-uuid-that-exceeds-maximum-length-over-36-chars"}

	x := New(config.KernelConfig{Type: "xray", LogLevel: "warn"})
	t.Cleanup(x.Stop)

	if err := x.Start(nc, []model.UserSpec{validUser}, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if _, _, err := x.UpdateUsers([]model.UserSpec{validUser, invalidUser}); err == nil {
		t.Fatal("expected UpdateUsers to return error on invalid UUID")
	}
	x.mu.Lock()
	countAfterUpdate := len(x.users)
	x.mu.Unlock()
	if countAfterUpdate != 1 {
		t.Fatalf("expected failed user not to be recorded in x.users, got %d users", countAfterUpdate)
	}

	if _, err := x.AddUsers([]model.UserSpec{invalidUser}); err == nil {
		t.Fatal("expected AddUsers to return error on invalid UUID")
	}
	x.mu.Lock()
	countAfterAdd := len(x.users)
	x.mu.Unlock()
	if countAfterAdd != 1 {
		t.Fatalf("expected failed AddUsers not to poison x.users, got %d users", countAfterAdd)
	}
}
