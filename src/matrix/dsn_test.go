package matrix

import "testing"

func TestEnsureConnectTimeoutURLForm(t *testing.T) {
	got := EnsureConnectTimeout("postgres://h/db?x=1")
	want := "postgres://h/db?connect_timeout=5&x=1"
	if got != want {
		t.Fatalf("URL form: got %q, want %q", got, want)
	}

	if got := EnsureConnectTimeout("postgres://h/db?connect_timeout=2"); got != "postgres://h/db?connect_timeout=2" {
		t.Fatalf("URL form with connect_timeout: got %q, want unchanged", got)
	}
}

func TestEnsureConnectTimeoutKeywordForm(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"appends without spaces", "host=h dbname=db", "host=h dbname=db connect_timeout=5"},
		{"appends with spaces", "host = h dbname = db", "host = h dbname = db connect_timeout=5"},
		{"carried value no spaces", "host=h connect_timeout=3", "host=h connect_timeout=3"},
		{"carried value with spaces", "host=h connect_timeout = 3", "host=h connect_timeout = 3"},
		{"carried quoted value", "host=h connect_timeout='3'", "host=h connect_timeout='3'"},
		{"unparseable appended leniently", "not-a-pair", "not-a-pair connect_timeout=5"},
		{"empty unchanged", "", ""},
		{"whitespace-only unchanged", "  ", "  "},
	}
	for _, tc := range cases {
		if got := EnsureConnectTimeout(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
