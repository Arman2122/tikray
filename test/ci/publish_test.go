package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistryPushRetries(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		calls   int
		success bool
	}{
		{"success", 1, true},
		{"transient", 2, true},
		{"unavailable", 4, false},
		{"denied", 1, false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			fake := `#!/bin/bash
set -eu
test "$1" = push
test "$2" = ghcr.io/example/tikray:v1.2.3-arm64
echo push >>calls
echo "private-diagnostic" >&2
case "$SCENARIO" in
  success) exit 0 ;;
  transient)
    if [[ $(wc -l <calls) -gt 1 ]]; then exit 0; fi
    echo "unknown blob" >&2 ;;
  unavailable) echo "502 Bad Gateway" >&2 ;;
  denied) echo "denied: access forbidden" >&2 ;;
esac
exit 1
`
			for name, body := range map[string]string{"docker": fake, "sleep": "#!/bin/bash\nexit 0\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			script, err := filepath.Abs("../../scripts/push-release-image.sh")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script, "ghcr.io/example/tikray:v1.2.3-arm64")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "SCENARIO=" + tc.kind}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.success || strings.Contains(string(out), "private-diagnostic") {
				t.Fatal("incorrect push status or unfiltered diagnostics")
			}
			data, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil || strings.Count(string(data), "push") != tc.calls {
				t.Fatal("unexpected push attempt count")
			}
		})
	}
}
