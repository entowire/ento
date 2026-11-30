package sshsig

import (
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSignVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	s, _ := ssh.NewSignerFromKey(priv)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	_, other, _ := ed25519.GenerateKey(nil)
	o, _ := ssh.NewSignerFromKey(other)
	otherLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(o.PublicKey())))
	msg := []byte("add rule")
	sig, err := Sign(s, "ento-change", msg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(sig, msg, "ento-change", []string{otherLine, line}); err != nil || got != line {
		t.Fatalf("verify: %q %v", got, err)
	}
	if _, err := Verify(sig, []byte("add another rule"), "ento-change", []string{line}); err == nil {
		t.Fatal("another message verifies")
	}
	if _, err := Verify(sig, msg, "file", []string{line}); err == nil {
		t.Fatal("another namespace verifies")
	}
	if _, err := Verify(sig, msg, "ento-change", []string{otherLine}); err == nil {
		t.Fatal("another person's key verifies")
	}
	if HardwareKey(line) {
		t.Fatal("an ed25519 key in a file is no hardware key")
	}
	if !HardwareKey("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGlUU6l/N5j+1ks2uC5GAsCZwVNdbj4NhPd1BSOVy7YEAAAABHNzaDo= x") {
		t.Fatal("an sk key is a hardware key")
	}
}

// TestOpenSSH: what ssh-keygen -Y sign makes verifies here, and what this package makes verifies
// with ssh-keygen -Y verify (where ssh-keygen is installed).
func TestOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "id")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	pub, _ := os.ReadFile(key + ".pub")
	line := strings.TrimSpace(string(pub))
	msg := filepath.Join(dir, "msg")
	os.WriteFile(msg, []byte("a change"), 0o600)
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "ento-change", msg).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	sig, _ := os.ReadFile(msg + ".sig")
	if _, err := Verify(sig, []byte("a change"), "ento-change", []string{line}); err != nil {
		t.Fatalf("ssh-keygen's signature: %v", err)
	}
	b, _ := os.ReadFile(key)
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := Sign(signer, "ento-change", []byte("a change"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(msg+".sig", ours, 0o600)
	allowed := filepath.Join(dir, "allowed")
	os.WriteFile(allowed, []byte("ann@example.com "+line+"\n"), 0o600)
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "ann@example.com", "-n", "ento-change", "-s", msg+".sig")
	cmd.Stdin = strings.NewReader("a change")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen does not verify ours: %s %v", out, err)
	}
}
