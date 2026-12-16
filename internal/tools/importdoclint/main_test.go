package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/grulicht/terraform-provider-wazuh/internal"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.md"), []byte("# good\n\n## Import\n\n```\nterraform import ...\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.md"), []byte("# bad\n\nNo heading here about importing.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := check(dir, map[string]bool{"wazuh_good": true, "wazuh_bad": true, "wazuh_gone": true})
	want := []string{
		"wazuh_bad (" + filepath.Join(dir, "bad.md") + "): no Import section",
		"wazuh_gone (" + filepath.Join(dir, "gone.md") + "): docs file missing",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("check() =\n%q\nwant\n%q", got, want)
	}
}

// TestImportableResourceTypes checks resources implementing
// resource.ResourceWithImportState are seen, and others are not.
func TestImportableResourceTypes(t *testing.T) {
	importable := internal.ImportableResourceTypes(context.Background())
	if !importable["wazuh_group"] {
		t.Error("wazuh_group (ResourceWithImportState) is not importable")
	}
	if importable["wazuh_agent_restart"] {
		t.Error("wazuh_agent_restart refuses import but is reported importable")
	}
}
