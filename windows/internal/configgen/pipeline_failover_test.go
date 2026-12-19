package configgen

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestAutoSelectorUsesCachedLatencyWithoutScheduledTests(t *testing.T) {
	nodes := sampleNodes()
	nodes[0].LastPingMs, nodes[1].LastPingMs, nodes[2].LastPingMs = 125, 48, 48
	for _, choice := range []string{TagAutoBest, "obsolete", nodes[2].Tag} {
		in := BuildInput{Nodes: nodes, Settings: model.DefaultSettings(), SelectedNodeTag: choice}
		cfg, err := BuildStruct(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range cfg.Outbounds {
			if out["type"] == "urltest" {
				t.Fatal("an automatic group would probe all nodes")
			}
		}
		main, auto := cfg.Outbounds[0], cfg.Outbounds[1]
		want := TagAutoBest
		if choice == nodes[2].Tag {
			want = choice
		}
		if main["tag"] != TagProxySelect || main["default"] != want || main["type"] != "selector" ||
			auto["tag"] != TagAutoBest || auto["default"] != nodes[1].Tag || auto["type"] != "selector" {
			t.Fatalf("unexpected selectors: %v / %v", main, auto)
		}
		if auto["interrupt_exist_connections"] != true || auto["interval"] != nil || auto["url"] != nil {
			t.Fatalf("auto must only interrupt its own connections on a deliberate change: %v", auto)
		}
		if !slices.Equal(auto["outbounds"].([]string), []string{nodes[0].Tag, nodes[1].Tag, nodes[2].Tag}) {
			t.Fatal("only real servers in the active subscription are eligible")
		}
		if cfg.Experimental.CacheFile.Enabled {
			t.Fatal("a persisted selector could override user choice")
		}
	}
	for _, tc := range []struct {
		ms    []int
		index int
	}{
		{[]int{0, 0, 0}, 0}, {[]int{-1, 0, 0}, 1}, {[]int{-1, 0, 75}, 2}, {[]int{-1, -1, -1}, 0},
	} {
		for i := range nodes {
			nodes[i].LastPingMs = tc.ms[i]
		}
		if AutoNodeTag(nodes) != nodes[tc.index].Tag {
			t.Errorf("initial automatic choice for %v", tc.ms)
		}
	}
}

func TestAutoSelectorFakeDNSCacheScope(t *testing.T) {
	in := BuildInput{Nodes: sampleNodes(), Settings: model.DefaultSettings(), SelectedNodeTag: TagAutoBest, CacheFilePath: "protected.db"}
	in.Settings.EnableFakeDNS = true
	getID := func() string {
		t.Helper()
		cfg, err := BuildStruct(in)
		if err != nil {
			t.Fatal(err)
		}
		cache := cfg.Experimental.CacheFile
		if !cache.Enabled || !cache.StoreFakeIP || cache.Path != in.CacheFilePath || cache.CacheID == "" {
			t.Fatalf("missing FakeDNS persistence: %+v", cache)
		}
		return cache.CacheID
	}
	initial := getID()
	if getID() != initial {
		t.Fatal("per-launch IDs would create unbounded persistence")
	}
	in.SelectedNodeTag = in.Nodes[1].Tag
	if getID() == initial {
		t.Fatal("saved choices must have separate scopes")
	}
	in.SelectedNodeTag = TagAutoBest
	in.Nodes[0].Server = "new.example.test"
	if getID() == initial {
		t.Fatal("same tags from a different subscription shared a selector")
	}
}
