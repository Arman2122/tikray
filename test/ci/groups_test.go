package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the group scheduler without requiring sudo, Docker or QEMU. The
// fake lab waits for both workers to start, then fails on shared lock files,
// output directories, or a cache that is missing its input.
func TestParallelGroups(t *testing.T) {
	for _, group := range []string{"routing-outage", "install-uninstall", "watchdog"} {
		t.Run(group, func(t *testing.T) {
			runGroup(t, group, "")
		})
	}
}

func TestGroupPropagatesFailure(t *testing.T) {
	for _, bad := range []string{"Routing", "Outage"} {
		runGroup(t, "routing-outage", bad)
	}
}

func runGroup(t *testing.T, group, fail string) {
	t.Helper()
	root := t.TempDir()
	const fake = `#!/bin/bash
set -eu
test "$1" = 7.25.3 && test "$2" = arm64
test -f "$TIKRAY_LAB_CACHE/ready/image"
mkdir -p "$TIKRAY_LAB_RESULTS"
if ! mkdir "$TIKRAY_LAB_CACHE/in-use"; then touch shared; exit 1; fi
trap 'rmdir "$TIKRAY_LAB_CACHE/in-use"' EXIT
side=${TIKRAY_LAB_RESULTS#"$PWD/results/"}
side=${side%%/*}
touch "active-$side"
for i in {1..100}; do
  test -e active-left && test -e active-right && break
  sleep .05
done
test -e active-left && test -e active-right
printf '%s\n' "$3" >> "called-$side"
test -z "$FAIL" || [[ "$3" != *"$FAIL"* ]]
`
	for _, dir := range []string{"scripts", "cache/ready", "results"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}

	for file, content := range map[string]string{"scripts/test-m3-chr.sh": fake, "cache/ready/image": "fixture"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("../../scripts/run-chr-group.sh")
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", script, group)
	c.Dir = root
	c.Env = []string{"PATH=/usr/bin:/bin", "TIKRAY_LAB_CHANNEL=7.25.3", "TIKRAY_LAB_ARCH=arm64", "TIKRAY_LAB_CACHE=" + root + "/cache", "TIKRAY_LAB_RESULTS=" + root + "/results", "FAIL=" + fail}
	output, err := c.CombinedOutput()
	if (err == nil) != (fail == "") {
		t.Fatalf("group %s, expected failure %t, err %v, output %s", group, fail != "", err, output)
	}
	if _, err := os.Stat(filepath.Join(root, "shared")); !os.IsNotExist(err) {
		t.Fatal("workers shared a cache")
	}
	// The root-owned test workers write into a runner-owned artifact root.
	err = filepath.Walk(filepath.Join(root, "results"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if path != filepath.Join(root, "results") && info.IsDir() && info.Mode().Perm()&0005 != 0005 {
			t.Errorf("artifact collector cannot read %s", filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls string
	for _, side := range []string{"left", "right"} {
		b, err := os.ReadFile(filepath.Join(root, "called-"+side))
		if err != nil {
			t.Fatal(err)
		}
		calls += string(b)
	}
	expected := map[string][]string{
		"routing-outage":    {"^TestM3Routing$", "^TestM3Outage$"},
		"install-uninstall": {"^TestM3Install$", "^TestM3Uninstall$"},
		"watchdog":          {"^TestM3Watchdog$/^control_restart$", "^TestM3Watchdog$/^runner_restart$", "^TestM3Watchdog$/^control_update_and_revert$", "^TestM3Watchdog$/^reboot_mid_update$"},
	}
	if strings.Join(expected[group], "\n")+"\n" != calls {
		t.Fatalf("unexpected test selection %q", calls)
	}
}

func TestSingleGroups(t *testing.T) {
	for group, want := range map[string]string{
		"clean-install": "^TestM3Install$/^clean_install$",
		"runner-update": "^TestM3Watchdog$/^runner_update_and_revert$",
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "scripts"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts/test-m3-chr.sh"), []byte("#!/bin/bash\nset -eu\necho \"$3\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		script, err := filepath.Abs("../../scripts/run-chr-group.sh")
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command("bash", script, group)
		c.Dir = dir
		c.Env = []string{"PATH=/usr/bin:/bin", "TIKRAY_LAB_CACHE=" + dir + "/cache", "TIKRAY_LAB_RESULTS=" + dir + "/results", "TIKRAY_LAB_CHANNEL=7.25.3", "TIKRAY_LAB_ARCH=arm64"}
		out, err := c.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("%s: wrong filter or runner failed: %v", group, err)
		}
	}
}
