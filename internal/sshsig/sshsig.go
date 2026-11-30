// Package sshsig makes and checks SSH signatures (OpenSSH's PROTOCOL.sshsig, what `ssh-keygen -Y
// sign` makes): a person's SSH key signs a change of a network's rights (constitution 2.1, 8.4),
// through ssh-agent, so that a key on a hardware key (sk-ssh-ed25519, sk-ecdsa) signs as well as one
// in a file. A namespace keeps a signature for one purpose from serving another.
package sshsig

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const magic = "SSHSIG"

// signedData is what the key signs for message msg in namespace (PROTOCOL.sshsig).
func signedData(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	var b bytes.Buffer
	b.WriteString(magic)
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		writeString(&b, f)
	}
	return b.Bytes()
}

// Sign signs msg in namespace with s (an ssh-agent's key, or any other) and returns the armored
// signature. An RSA key signs with SHA-512 (rsa-sha2-512), as ssh-keygen does.
func Sign(s ssh.Signer, namespace string, msg []byte) ([]byte, error) {
	data := signedData(namespace, msg)
	var sig *ssh.Signature
	var err error
	if as, ok := s.(ssh.AlgorithmSigner); ok && s.PublicKey().Type() == ssh.KeyAlgoRSA {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	} else {
		sig, err = s.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(magic)
	binary.Write(&b, binary.BigEndian, uint32(1))
	for _, f := range [][]byte{s.PublicKey().Marshal(), []byte(namespace), nil, []byte("sha512"), ssh.Marshal(sig)} {
		writeString(&b, f)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: b.Bytes()}), nil
}

// Verify checks that armored is a signature of msg in namespace by one of keys (authorized_keys
// lines), and returns that key's line.
func Verify(armored, msg []byte, namespace string, keys []string) (string, error) {
	block, _ := pem.Decode(armored)
	if block == nil || block.Type != "SSH SIGNATURE" {
		return "", errors.New("not an SSH signature")
	}
	r := block.Bytes
	if !bytes.HasPrefix(r, []byte(magic)) {
		return "", errors.New("no SSHSIG magic")
	}
	r = r[len(magic):]
	if len(r) < 4 || binary.BigEndian.Uint32(r) != 1 {
		return "", errors.New("unknown version")
	}
	r = r[4:]
	var fields [5][]byte
	var err error
	for i := range fields {
		if fields[i], r, err = readString(r); err != nil {
			return "", err
		}
	}
	pubBlob, ns, hashAlg, sigBlob := fields[0], fields[1], fields[3], fields[4]
	if string(ns) != namespace {
		return "", fmt.Errorf("signed for %q, not %q", ns, namespace)
	}
	if string(hashAlg) != "sha512" {
		return "", fmt.Errorf("hash %q", hashAlg)
	}
	var line string
	var pub ssh.PublicKey
	for _, k := range keys {
		p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err == nil && bytes.Equal(p.Marshal(), pubBlob) {
			line, pub = k, p
			break
		}
	}
	if pub == nil {
		return "", errors.New("signed by a key that is not the person's")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlob, &sig); err != nil {
		return "", err
	}
	if err := pub.Verify(signedData(namespace, msg), &sig); err != nil {
		return "", err
	}
	return line, nil
}

// HardwareKey reports whether an authorized_keys line is a key on a hardware key (FIDO: sk-...),
// which nothing that reads a file can sign with (constitution 2.1: ento warns of the others).
func HardwareKey(line string) bool {
	p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return err == nil && strings.HasPrefix(p.Type(), "sk-")
}

// Normalize is an authorized_keys line as kept: its type and key, without options or comment.
func Normalize(line string) (string, error) {
	p, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", fmt.Errorf("not an SSH public key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))), nil
}

// AgentSigners are the keys of the ssh-agent at $SSH_AUTH_SOCK (none without one).
func AgentSigners() ([]ssh.Signer, func(), error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, func() {}, nil
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, func() {}, err
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, func() {}, err
	}
	return signers, func() { conn.Close() }, nil
}

func readString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, errors.New("truncated")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func writeString(w *bytes.Buffer, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	w.Write(n[:])
	w.Write(b)
}
