package service

import (
	"strings"
	"testing"
	"time"
)

func TestDetectWallClockSleepJump(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC).UnixNano()
	tNormal := t0 + int64(2*time.Second)
	if woke, _ := DetectWallClockSleepJump(t0, tNormal, wakeJumpThreshold); woke {
		t.Fatal("обычный 2-секундный тик не должен считаться выходом из сна")
	}

	tAfterLidClose := t0 + int64(45*time.Second)
	woke, dur := DetectWallClockSleepJump(t0, tAfterLidClose, wakeJumpThreshold)
	if !woke || dur != 45*time.Second {
		t.Fatalf("ожидалось срабатывание детектора пробуждения MacBook (45s), получено woke=%v dur=%v", woke, dur)
	}
}

func TestParseDarwinRouteGetAndPrimaryDNSHealth(t *testing.T) {
	utunRouteOut := `
   route to: one.one.one.one
destination: 0.0.0.0
       mask: 128.0.0.0
  interface: utun6
      flags: <UP,DONE,STATIC,PRCLONING>
`
	if got := ParseDarwinRouteGetInterface(utunRouteOut); got != "utun6" {
		t.Fatalf("ожидался utun6, получено %q", got)
	}

	wipedEn0RouteOut := `
   route to: 1.1.1.1
destination: default
    gateway: 192.168.1.1
  interface: en0
`
	if got := ParseDarwinRouteGetInterface(wipedEn0RouteOut); got != "en0" {
		t.Fatalf("ожидался en0 (сброшенный маршрут после сна), получено %q", got)
	}

	healthyScutil := `
DNS configuration

resolver #1
  nameserver[0] : 172.20.0.2
  if_index : 21 (utun6)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : local
`
	if !ParseDarwinPrimaryDNSHealthy(healthyScutil) {
		t.Fatal("туннельный DNS 172.20.0.2 (utun6) должен определяться как здоровый")
	}

	brokenScutilAfterSleep := `
DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  if_index : 11 (en0)
  flags    : Request A records
`
	if ParseDarwinPrimaryDNSHealthy(brokenScutilAfterSleep) {
		t.Fatal("сброшенный на роутер 192.168.1.1 (en0) системный DNS должен определяться как требующий восстановления!")
	}
}

func TestBuildLaunchDaemonPlistOnDemandPathStateAndAuto(t *testing.T) {
	plistManual := BuildLaunchDaemonPlist(
		"/Applications/Deffron Connect.app/Contents/Resources/bin/myvpn-daemon",
		"/Applications/Deffron Connect.app/Contents/Resources/bin",
		"/Users/example/Library/Application Support/MyVPN/data",
		false,
	)
	if !strings.Contains(plistManual, MacDaemonLabel) || !strings.Contains(plistManual, "<key>PathState</key>") || !strings.Contains(plistManual, "daemon.wake") {
		t.Fatalf("ручной режим LaunchDaemon обязан содержать PathState триггер daemon.wake для старта без пароля:\n%s", plistManual)
	}
	if !strings.Contains(plistManual, "<key>RunAtLoad</key>\n\t<false/>") {
		t.Fatalf("по умолчанию RunAtLoad должен быть выключен:\n%s", plistManual)
	}

	plistAuto := BuildLaunchDaemonPlist(
		"/Applications/Deffron Connect.app/Contents/Resources/bin/myvpn-daemon",
		"/Applications/Deffron Connect.app/Contents/Resources/bin",
		"/Users/example/Library/Application Support/MyVPN/data",
		true,
	)
	if !strings.Contains(plistAuto, "<key>RunAtLoad</key>\n\t<true/>") || strings.Contains(plistAuto, "PathState") {
		t.Fatalf("авто-режим LaunchDaemon должен включать RunAtLoad=true и KeepAlive=true:\n%s", plistAuto)
	}
}
