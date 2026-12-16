package adapters

import (
	"os"
	"strings"
	"testing"
)

func projectFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../../" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBootstrapTrustAndReleaseLines(t *testing.T) {
	// Archive digests are part of the installer itself. The script that carries
	// those digests and the bootstrap that imports it must arrive intact.
	const tmpl = "scripts/bootstrap.rsc.tmpl"
	for _, path := range []string{tmpl, "README.md", "routeros/README.md", "docs/wiki/Installation-Guide.md"} {
		text := projectFile(t, path)
		found := false
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "/tool/fetch ") {
				continue
			}
			found = true
			if !strings.Contains(line, "check-certificate=yes ") {
				t.Errorf("%s: fetch must verify the server certificate", path)
			}
		}
		if !found {
			t.Errorf("%s: missing download instructions", path)
		}
	}

	script := projectFile(t, tmpl)
	release := projectFile(t, ".github/workflows/release.yml")
	if strings.Count(script, "@TIKRAY_RELEASE_BASE@") != 1 {
		t.Error("missing or duplicate release placeholder")
	}
	// Ensure the bootstrap selects exactly the versions the packaged script
	// will accept, including the first patch of each long-term branch.
	versions := []string{"7.25.3", "7.24.6", "7.23.8"}
	for _, version := range versions {
		profile, err := Installed(version, "arm64", "RB5009")
		if err != nil {
			t.Fatal(err)
		}
		pattern := strings.NewReplacer(`\`, `\\`, `$`, `\$`).Replace(profile.InstallerVersionPattern())
		if !strings.Contains(script, `$version ~ "`+pattern+`") do={ :set line "`+version+`"`) {
			t.Errorf("bootstrap and installer differ for %s", version)
		}
	}
	if !strings.Contains(release, "for ver in "+strings.Join(versions, " ")+"; do") {
		t.Error("release workflow must package every bootstrap target")
	}
}

func TestReleaseCHRTargets(t *testing.T) {
	const version = "7.25.3"
	matrix := projectFile(t, ".github/workflows/chr.yml")
	runner := projectFile(t, "scripts/test-m3-chr.sh")
	for _, arch := range []string{"x86_64", "arm64"} {
		if !strings.Contains(matrix, `"version":"`+version+`","ros_arch":"`+arch+`"`) || !strings.Contains(runner, version+"-"+arch) {
			t.Errorf("missing CHR acceptance target %s %s", version, arch)
		}
	}
	release := projectFile(t, ".github/workflows/release.yml")
	check := strings.Index(release, "scripts/test-release-chr.sh")
	if check < 0 || check < strings.Index(release, "Sign archives") || check > strings.Index(release, "Push images to GHCR") {
		t.Error("test signed archives on CHR before publishing")
	}
}
