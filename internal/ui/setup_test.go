package ui

import (
	"os"
	"strings"
	"testing"
)

func TestSetupInstructionsSelectInstalledContainer(t *testing.T) {
	installer, err := os.ReadFile("../../routeros/install.rsc")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../web/src/views/SetupLogin.svelte")
	if err != nil {
		t.Fatal(err)
	}
	const tag = "tikray:tikray"
	if !strings.Contains(string(installer), `:local ownedTag "`+tag+`"`) ||
		!strings.Contains(string(page), `[find comment="`+tag+`"]`) {
		t.Fatal("setup instructions and control container tag must match")
	}
}
