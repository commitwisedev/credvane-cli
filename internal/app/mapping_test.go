package app

import (
	"strings"
	"testing"
)

func TestDefaultName(t *testing.T) {
	for in, want := range map[string]string{"deploy-key": "DEPLOY_KEY", "npm.token": "NPM_TOKEN", "a_b": "A_B"} {
		if got, err := DefaultName(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	if _, err := DefaultName("1password"); err == nil {
		t.Error("a name starting with a digit was accepted")
	}
}

func TestParseDotenv(t *testing.T) {
	entries, err := ParseDotenv(strings.NewReader(`
# comment
A=credvane://deploy-key
export B = 'single # not a comment'
C="esc\"aped\n" # comment
D=plain value # comment
E=
`), "f")
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{Name: "A", Spec: "deploy-key", FromFile: true},
		{Name: "B", Plain: "single # not a comment", FromFile: true},
		{Name: "C", Plain: "esc\"aped\n", FromFile: true},
		{Name: "D", Plain: "plain value", FromFile: true},
		{Name: "E", Plain: "", FromFile: true},
	}
	if len(entries) != len(want) {
		t.Fatalf("%+v", entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, entries[i], want[i])
		}
	}
	for _, bad := range []string{"no-equals", "1A=x", `A="open`, "A=credvane://", "A=credvane://a/b"} {
		if _, err := ParseDotenv(strings.NewReader(bad), "f"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMergeRejectsTwoSpecsForOneName(t *testing.T) {
	_, err := Merge(nil, []Entry{{Name: "X", Spec: "a"}, {Name: "X", Spec: "b"}})
	if err == nil {
		t.Fatal("accepted")
	}
}
