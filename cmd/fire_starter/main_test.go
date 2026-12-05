package main

import "testing"

func TestBindHostFromAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{":8765", "0.0.0.0"},     // wildcard: must NOT look loopback
		{"0.0.0.0:9", "0.0.0.0"}, // explicit wildcard
		{"[::]:9", "::"},         // IPv6 wildcard
		{"127.0.0.1:8765", "127.0.0.1"},
		{"localhost:1", "localhost"},
		{"[::1]:80", "::1"},
		{"noport", "noport"}, // no separator: guard sees the raw string
	}
	for _, tc := range cases {
		if got := bindHostFromAddr(tc.addr); got != tc.want {
			t.Errorf("bindHostFromAddr(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}
