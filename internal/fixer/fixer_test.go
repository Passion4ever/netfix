package fixer

import (
	"testing"
	"time"

	"network-fixer/internal/model"
)

func TestSnapshotSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	s1 := model.Snapshot{
		ID:          "20261226-100000",
		CreatedAt:   time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
		Reason:      "test-1",
		ServiceName: "Wi-Fi",
		DNSServers:  []string{"8.8.8.8", "223.5.5.5"},
	}
	s2 := model.Snapshot{
		ID:          "20261226-110000",
		CreatedAt:   time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC),
		Reason:      "test-2",
		ServiceName: "Wi-Fi",
		IsDHCPDNS:   true,
	}

	if err := SaveSnapshot(dir, s1); err != nil {
		t.Fatal(err)
	}
	if err := SaveSnapshot(dir, s2); err != nil {
		t.Fatal(err)
	}

	latest, err := LoadSnapshot(dir, "latest")
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != s2.ID {
		t.Fatalf("expected latest snapshot %s, got %s", s2.ID, latest.ID)
	}

	specific, err := LoadSnapshot(dir, s1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(specific.DNSServers) != 2 || specific.DNSServers[0] != "8.8.8.8" {
		t.Fatalf("unexpected DNSServers in %+v", specific)
	}
}

func TestBuildPlanOrderingAndDedup(t *testing.T) {
	report := model.Report{
		Connectivity: model.ConnectivityCheck{
			ActiveService:    "Wi-Fi",
			DefaultInterface: "en0",
		},
		Findings: []model.Finding{
			{
				Code:       model.IssuePlainForeignDNS,
				FixActions: []model.FixActionType{model.ActionSetCleanDNS, model.ActionFlushDNSCache},
			},
			{
				Code:       model.IssueZombieSystemProxy,
				FixActions: []model.FixActionType{model.ActionDisableSysProxy, model.ActionFlushDNSCache},
			},
		},
	}

	plan := BuildPlan(report, Options{DNSPolicy: "clean"})
	if len(plan) != 3 {
		t.Fatalf("expected 3 deduplicated steps, got %d: %+v", len(plan), plan)
	}
	if plan[0].Action != model.ActionDisableSysProxy ||
		plan[1].Action != model.ActionSetCleanDNS ||
		plan[2].Action != model.ActionFlushDNSCache {
		t.Fatalf("unexpected plan order: %+v", plan)
	}
}
