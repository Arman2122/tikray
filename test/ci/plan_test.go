package ci

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestCHRPlan(t *testing.T) {
	for _, tc := range []struct {
		event, target, group, hit string
		want                      string
		jobs                      int
	}{
		{"pull_request", "", "", "", "7.25.3-x86_64 7.24.6-x86_64", 8},
		{"push", "", "", "", "7.25.3-x86_64 7.24.6-x86_64", 8},
		{"schedule", "", "", "false", "7.25.3-arm64", 4},
		{"schedule", "", "", "true", "7.25.3-arm64", 1},
		{"workflow_dispatch", "arm64", "full", "true", "7.25.3-arm64", 4},
		{"workflow_dispatch", "stable", "routing-outage", "", "7.25.3-x86_64", 1},
		{"workflow_dispatch", "long-term", "runner-update", "", "7.24.6-x86_64", 1},
		{"workflow_dispatch", "all", "full", "", "7.25.3-x86_64 7.24.6-x86_64 7.25.3-arm64", 12},
	} {
		t.Run(tc.event+"-"+tc.target+"-"+tc.group+tc.hit, func(t *testing.T) {
			c := exec.Command("bash", "../../scripts/chr-matrix.sh", tc.event, tc.target, tc.group, tc.hit)
			raw, err := c.Output()
			if err != nil {
				t.Fatal(err)
			}
			var matrix struct {
				Target []struct {
					Version string
					Arch    string `json:"ros_arch"`
					Go      string `json:"go_arch"`
				}
				Group []string
			}
			if err := json.Unmarshal(raw, &matrix); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, target := range matrix.Target {
				got = append(got, target.Version+"-"+target.Arch)
				if target.Go != map[string]string{"arm64": "arm64", "x86_64": "amd64"}[target.Arch] {
					t.Fatal("mismatched container architecture")
				}
			}
			if strings.Join(got, " ") != tc.want || len(got)*len(matrix.Group) != tc.jobs {
				t.Fatalf("unexpected matrix: %s", raw)
			}
			if tc.event == "schedule" && tc.hit == "true" && matrix.Group[0] != "clean-install" {
				t.Fatal("unchanged nightly must boot a real guest")
			}
			if tc.group != "" && tc.group != "full" && matrix.Group[0] != tc.group {
				t.Fatal("wrong manual selection")
			}
		})
	}
}

func TestCHRPlanRejectsUnknownSelections(t *testing.T) {
	for _, args := range [][]string{{"workflow_dispatch", "arm64", "unknown"}, {"workflow_dispatch", "unknown", "full"}, {"invalid"}} {
		if err := exec.Command("bash", append([]string{"../../scripts/chr-matrix.sh"}, args...)...).Run(); err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
}
