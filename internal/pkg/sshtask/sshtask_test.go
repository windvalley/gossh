/*
Copyright © 2021 windvalley

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package sshtask

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/windvalley/gossh/internal/pkg/configflags"
	"github.com/windvalley/gossh/pkg/inventory"
)

const testInventory = `web1 host=192.168.3.100
web2 host=192.168.3.101

[excltest_web]
ws1 host=192.168.3.102
ws2 host=192.168.3.103

[excltest_db]
db1 host=192.168.3.104
`

// newExcludeTestTask builds a Task with the given excludes and prepares its
// exclusion state. When withInventory is true an inventory file is written and
// parsed too, so that inventory groups are resolvable.
func newExcludeTestTask(t *testing.T, excludes []string, withInventory bool) *Task {
	t.Helper()

	cfg := configflags.New()
	cfg.Hosts.Excludes = excludes

	// Production expands host patterns in '--hosts.excludes' here.
	if err := cfg.Hosts.Complete(); err != nil {
		t.Fatalf("complete hosts config: %v", err)
	}

	if withInventory {
		invFile := filepath.Join(t.TempDir(), "hosts.txt")
		if err := os.WriteFile(invFile, []byte(testInventory), 0o600); err != nil {
			t.Fatalf("write inventory: %v", err)
		}

		cfg.Hosts.Inventory = invFile

		if err := inventory.Parse(invFile); err != nil {
			t.Fatalf("parse inventory: %v", err)
		}
	}

	task := &Task{configFlags: cfg}
	task.resolveExcludes()

	return task
}

func TestIsExcludedHost(t *testing.T) {
	tests := []struct {
		name     string
		excludes []string
		alias    string
		host     string
		want     bool
	}{
		{
			name:     "no excludes never matches",
			excludes: nil,
			alias:    "192.168.3.100",
			host:     "192.168.3.100",
			want:     false,
		},
		{
			name:     "match by ip",
			excludes: []string{"192.168.3.100"},
			alias:    "192.168.3.100",
			host:     "192.168.3.100",
			want:     true,
		},
		{
			name:     "match by alias when ip differs",
			excludes: []string{"web1"},
			alias:    "web1",
			host:     "192.168.3.100",
			want:     true,
		},
		{
			name:     "match by real host when alias differs",
			excludes: []string{"192.168.3.100"},
			alias:    "web1",
			host:     "192.168.3.100",
			want:     true,
		},
		{
			name:     "case insensitive alias match",
			excludes: []string{"WEB1"},
			alias:    "web1",
			host:     "192.168.3.100",
			want:     true,
		},
		{
			name:     "no match for other host",
			excludes: []string{"192.168.3.100"},
			alias:    "web2",
			host:     "192.168.3.101",
			want:     false,
		},
		{
			name:     "one of many excludes matches",
			excludes: []string{"192.168.3.101", "192.168.3.102", "web1"},
			alias:    "web1",
			host:     "192.168.3.100",
			want:     true,
		},
		{
			name:     "empty string exclude does not match",
			excludes: []string{""},
			alias:    "web1",
			host:     "192.168.3.100",
			want:     false,
		},
		{
			name:     "partial ip is not a match",
			excludes: []string{"192.168.3.10"},
			alias:    "web2",
			host:     "192.168.3.101",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			task := newExcludeTestTask(t, tt.excludes, false)

			if got := task.isExcludedHost(tt.alias, tt.host); got != tt.want {
				t.Errorf("isExcludedHost(%q, %q) = %v, want %v", tt.alias, tt.host, got, tt.want)
			}
		})
	}
}

func TestIsExcludedHostByGroup(t *testing.T) {
	tests := []struct {
		name     string
		excludes []string
		alias    string
		host     string
		want     bool
	}{
		{
			name:     "exclude by group name",
			excludes: []string{"excltest_web"},
			alias:    "ws1",
			host:     "192.168.3.102",
			want:     true,
		},
		{
			name:     "group does not cover other group",
			excludes: []string{"excltest_web"},
			alias:    "db1",
			host:     "192.168.3.104",
			want:     false,
		},
		{
			name:     "group does not cover ungrouped host",
			excludes: []string{"excltest_web"},
			alias:    "web2",
			host:     "192.168.3.101",
			want:     false,
		},
		{
			name:     "group name is case insensitive",
			excludes: []string{"EXCLTEST_WEB"},
			alias:    "ws2",
			host:     "192.168.3.103",
			want:     true,
		},
		{
			name:     "group and ip in the same flag",
			excludes: []string{"excltest_web", "192.168.3.104"},
			alias:    "db1",
			host:     "192.168.3.104",
			want:     true,
		},
		{
			name:     "unknown group name does not match",
			excludes: []string{"excltest_nope"},
			alias:    "ws1",
			host:     "192.168.3.102",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			task := newExcludeTestTask(t, tt.excludes, true)

			if got := task.isExcludedHost(tt.alias, tt.host); got != tt.want {
				t.Errorf("isExcludedHost(%q, %q) = %v, want %v", tt.alias, tt.host, got, tt.want)
			}
		})
	}
}

func TestResolveExcludedGroups(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web", "192.168.3.101", "excltest_nope"}, true)

	// Only the members of 'excltest_web' are pre-expanded into excludedHosts,
	// keyed by both their alias and their real host. A plain host entry and an
	// unknown group name are not groups, so they add nothing here.
	want := map[string]string{
		"ws1":           "excltest_web",
		"ws2":           "excltest_web",
		"192.168.3.102": "excltest_web",
		"192.168.3.103": "excltest_web",
	}

	if len(task.excludedHosts) != len(want) {
		t.Fatalf("got %d excluded hosts, want %d: %v", len(task.excludedHosts), len(want), task.excludedHosts)
	}

	for host, entry := range want {
		if got := task.excludedHosts[host]; got != entry {
			t.Errorf("excludedHosts[%q] = %q, want %q", host, got, entry)
		}
	}
}

func TestResolveExcludedGroupsWithoutInventory(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web"}, false)

	if len(task.excludedHosts) != 0 {
		t.Errorf("got %d excluded hosts without an inventory file, want 0", len(task.excludedHosts))
	}
}

func TestGetAllHostsExcludes(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web", "web2"}, true)
	task.defaultUser = "tester"

	hosts, err := task.getAllHosts()
	if err != nil {
		t.Fatalf("getAllHosts: %v", err)
	}

	got := make([]string, 0, len(hosts))
	for _, v := range hosts {
		got = append(got, v.Alias)
	}

	want := []string{"web1", "db1"}
	if len(got) != len(want) {
		t.Fatalf("got hosts %v, want %v", got, want)
	}

	for i, v := range want {
		if got[i] != v {
			t.Errorf("got hosts %v, want %v", got, want)

			break
		}
	}
}

func TestListHostsExcludes(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web", "web2"}, true)

	hosts, err := task.ListHosts()
	if err != nil {
		t.Fatalf("ListHosts: %v", err)
	}

	want := []string{"web1", "db1"}
	if len(hosts) != len(want) {
		t.Fatalf("got hosts %v, want %v", hosts, want)
	}

	for i, v := range want {
		if hosts[i] != v {
			t.Errorf("got hosts %v, want %v", hosts, want)

			break
		}
	}
}

func TestUnmatchedExcludes(t *testing.T) {
	task := newExcludeTestTask(t, []string{"web2", "192.168.3.[100-101]", "nosuchhost"}, true)
	task.defaultUser = "tester"

	if _, err := task.getAllHosts(); err != nil {
		t.Fatalf("getAllHosts: %v", err)
	}

	// Every exclude entry except 'nosuchhost' matches a target host, so only it
	// must be reported. The patterns were expanded by Hosts.Complete.
	targets := []string{
		"web1", "192.168.3.100",
		"web2", "192.168.3.101",
		"ws1", "192.168.3.102",
		"ws2", "192.168.3.103",
		"db1", "192.168.3.104",
	}

	unmatched := task.unmatchedExcludes(targets)
	if len(unmatched) != 1 || unmatched[0] != "nosuchhost" {
		t.Errorf("got unmatched excludes %v, want [nosuchhost]", unmatched)
	}
}

func TestIsExcludedHostMarksAllOverlappingEntries(t *testing.T) {
	task := newExcludeTestTask(t, []string{"web1", "192.168.3.100"}, false)

	if !task.isExcludedHost("web1", "192.168.3.100") {
		t.Fatal("expected host to be excluded")
	}

	// Both entries describe the same host and must both count as matched,
	// otherwise the unmatched-entry warning reports a false positive.
	if unmatched := task.unmatchedExcludes([]string{"web1", "192.168.3.100"}); len(unmatched) != 0 {
		t.Errorf("got unmatched excludes %v, want none", unmatched)
	}
}

func TestWarnUnmatchedExcludesOnlyOnce(t *testing.T) {
	task := newExcludeTestTask(t, []string{"nosuchhost"}, true)
	task.defaultUser = "tester"

	if _, err := task.getAllHosts(); err != nil {
		t.Fatalf("first getAllHosts: %v", err)
	}

	// The second resolution, as subcommand 'fetch' performs per host, must stay
	// consistent; sync.Once latches the warning itself.
	if _, err := task.getAllHosts(); err != nil {
		t.Fatalf("second getAllHosts: %v", err)
	}

	warned := false
	task.warnOnce.Do(func() { warned = true })

	if warned {
		t.Error("the unmatched-exclude warning must be emitted at most once")
	}
}

// TestConcurrentGetAllHosts covers the subcommand 'fetch' path: batchssh calls
// SSH() from multiple workers, and FetchTask.SSH() calls getAllHosts() for every
// host. Run with -race to catch unsynchronized access to the exclusion state.
func TestConcurrentGetAllHosts(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web", "192.168.3.999"}, true)
	task.defaultUser = "tester"

	const workers = 8

	var wg sync.WaitGroup

	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()

			hosts, err := task.getAllHosts()
			if err != nil {
				t.Errorf("getAllHosts: %v", err)

				return
			}

			// 'excltest_web' is excluded, leaving web1, web2 and db1.
			if len(hosts) != 3 {
				t.Errorf("got %d hosts concurrently, want 3", len(hosts))
			}
		}()
	}

	wg.Wait()
}

// TestExcludeByGroupWithoutExplicitPrepare guards the ordering between the
// inventory parse and the group resolution: excluded group members must be
// recognised even though resolveExcludes runs before any host is resolved.
func TestExcludeByGroupWithoutExplicitPrepare(t *testing.T) {
	task := newExcludeTestTask(t, []string{"excltest_web"}, true)
	task.defaultUser = "tester"

	task.excludesOnce = sync.Once{}
	task.inventoryOnce = sync.Once{}

	hosts, err := task.getAllHosts()
	if err != nil {
		t.Fatalf("getAllHosts: %v", err)
	}

	for _, v := range hosts {
		if v.Alias == "ws1" || v.Alias == "ws2" {
			t.Errorf("hosts of the excluded group must be skipped, got %q", v.Alias)
		}
	}

	if len(hosts) != 3 {
		t.Errorf("got %d hosts, want 3 (web1, web2, db1)", len(hosts))
	}
}
