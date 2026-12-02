package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// cannedSSHIDOutput is what the in-process server replies to an `id` exec.
const cannedSSHIDOutput = "uid=0(root) gid=0(root) groups=0(root)\n"

// sshTestServer is an in-process x/crypto/ssh server bound to 127.0.0.1 on an
// ephemeral port, accepting password auth for exactly one pair. Failed
// handshakes (wrong credentials) come back as server-side auth errors, just
// like a real sshd.
type sshTestServer struct {
	listener net.Listener
	addr     string // host:port
	signer   ssh.Signer
}

func newSSHTestServer(t *testing.T, user, pass string) *sshTestServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	config := &ssh.ServerConfig{
		PublicKeyCallback: nil,
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() == user && string(password) == pass {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected for %q", conn.User())
		},
	}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &sshTestServer{listener: listener, addr: listener.Addr().String(), signer: signer}
	go srv.serve(config)
	return srv
}

func (s *sshTestServer) serve(config *ssh.ServerConfig) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, chans, reqs, err := ssh.NewServerConn(c, config)
			if err != nil {
				return // failed handshake / rejected auth
			}
			go ssh.DiscardRequests(reqs)
			for newChannel := range chans {
				if newChannel.ChannelType() != "session" {
					newChannel.Reject(ssh.UnknownChannelType, "unsupported")
					continue
				}
				channel, channelReqs, err := newChannel.Accept()
				if err != nil {
					continue
				}
				go func(ch ssh.Channel, chReqs <-chan *ssh.Request) {
					for req := range chReqs {
						if req.Type != "exec" {
							req.Reply(false, nil)
							continue
						}
						req.Reply(true, nil)
						ch.Write([]byte(cannedSSHIDOutput))
						// exit-status 0 (uint32 big endian)
						ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						ch.Close()
					}
				}(channel, channelReqs)
			}
		}(conn)
	}
}

func (s *sshTestServer) close(t *testing.T) {
	t.Helper()
	_ = s.listener.Close()
}

func TestSSHCredentialReplay_ConfirmedAndFailed(t *testing.T) {
	srv := newSSHTestServer(t, "root", "s3cret")
	defer srv.close(t)

	module := NewSSHCredentialReplay([]string{srv.addr}, []SSHCredential{
		{Username: "root", Password: "s3cret"},   // valid pair
		{Username: "root", Password: "wrong-pw"}, // invalid pair
	})

	rows, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %d: %+v", len(rows), rows)
	}

	// Row order is not guaranteed under the worker pool; find both.
	var confirmed, failed *SSHReplayResult
	for i := range rows {
		switch rows[i].Status {
		case sshStatusConfirmed:
			confirmed = &rows[i]
		case sshStatusFailed:
			failed = &rows[i]
		}
	}
	if confirmed == nil {
		t.Fatalf("no confirmed row: %+v", rows)
	}
	if failed == nil {
		t.Fatalf("no failed row: %+v", rows)
	}

	if confirmed.Username != "root" || confirmed.Host != srv.addr {
		t.Errorf("confirmed row identity wrong: %+v", confirmed)
	}
	if !strings.Contains(confirmed.Detail, "uid=0(root)") {
		t.Errorf("confirmed detail missing canned id output: %q", confirmed.Detail)
	}
	if !strings.Contains(confirmed.Detail, "SHA256:") {
		t.Errorf("confirmed detail missing host key fingerprint: %q", confirmed.Detail)
	}
	if failed.Detail == "" || strings.Contains(failed.Detail, "skipped") {
		t.Errorf("failed row should carry an auth rejection detail: %+v", failed)
	}

	// The confirmed replay recorded a full PoC with transcript + fingerprint.
	pocs := module.GetPoCs()
	if len(pocs) != 1 {
		t.Fatalf("want exactly 1 PoC, got %d", len(pocs))
	}
	poc := pocs[0]
	if !strings.Contains(poc.Request, "ssh root@") || !strings.Contains(poc.Request, "SHA256:") {
		t.Errorf("PoC request missing credential line or fingerprint: %q", poc.Request)
	}
	if !strings.Contains(poc.Response, "uid=0(root)") {
		t.Errorf("PoC response missing id transcript: %q", poc.Response)
	}
}

func TestSSHCredentialReplay_PerHostAuthFailureCap(t *testing.T) {
	srv := newSSHTestServer(t, "root", "s3cret")
	defer srv.close(t)

	// Six wrong pairs against one host: five dials fail, the sixth is skipped.
	var creds []SSHCredential
	for i := range 6 {
		creds = append(creds, SSHCredential{Username: "root", Password: fmt.Sprintf("bad-%d", i)})
	}
	module := NewSSHCredentialReplay([]string{srv.addr}, creds)

	rows, err := module.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(rows) != 6 {
		t.Fatalf("want 6 rows, got %d: %+v", len(rows), rows)
	}
	skipped := 0
	for _, row := range rows {
		if strings.Contains(row.Detail, "skipped: per-host auth-failure cap") {
			skipped++
		}
	}
	if skipped != 1 {
		t.Fatalf("want exactly 1 skipped row after the cap, got %d: %+v", skipped, rows)
	}
}

func TestSSHCredentialReplay_FactoryRejectsMissingInput(t *testing.T) {
	factory, ok := GetModuleFactory("ssh_credential_replay")
	if !ok {
		t.Fatalf("ssh_credential_replay not registered")
	}
	if _, err := factory(map[string]any{"targets": []any{"127.0.0.1"}}, func(string) {}); err == nil {
		t.Errorf("expected error when credentials are missing")
	}
	if _, err := factory(map[string]any{"credentials": []any{map[string]any{"username": "u", "password": "p"}}}, func(string) {}); err == nil {
		t.Errorf("expected error when targets are missing")
	}
}

func TestParseSSHTargets(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    []string
	}{
		{"comma string defaults port 22", map[string]any{"targets": "hosta, hostb:2222"}, []string{"hosta:22", "hostb:2222"}},
		{"any slice", map[string]any{"targets": []any{"10.0.0.1", "10.0.0.2:2022"}}, []string{"10.0.0.1:22", "10.0.0.2:2022"}},
		{"string slice", map[string]any{"targets": []string{"[::1]:22"}}, []string{"[::1]:22"}},
		{"host map", map[string]any{"targets": []any{map[string]any{"host": "h", "port": "2222"}}}, []string{"h:2222"}},
		{"host map default port", map[string]any{"targets": []any{map[string]any{"host": "h"}}}, []string{"h:22"}},
		{"bare IPv6 default port", map[string]any{"targets": "[::1]"}, []string{"[::1]:22"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseSSHTargets(tc.payload)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestParseSSHCredentials(t *testing.T) {
	payload := map[string]any{
		"credentials": []any{
			map[string]any{"username": "a", "password": "p1"},
			map[string]any{"username": "b", "password": "p2"},
		},
	}
	got := parseSSHCredentials(payload)
	if len(got) != 2 || got[0].Username != "a" || got[1].Password != "p2" {
		t.Fatalf("got %+v", got)
	}

	// Falls back to the session plumbing's single username/password.
	got = parseSSHCredentials(map[string]any{"username": "solo", "password": "pw"})
	if len(got) != 1 || got[0] != (SSHCredential{Username: "solo", Password: "pw"}) {
		t.Fatalf("got %+v", got)
	}
}
