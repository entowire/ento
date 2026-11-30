package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"entowire.com/ento/internal/agent"
	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/sshsig"
)

// signedDo makes a change of rights signed with the person's SSH key, where it can (0.69;
// constitution 8.4): it asks the control node for the exact change (api.HeaderChange "prepare"),
// shows it, signs it with the first key of the ssh-agent that is the person's, and sends it with the
// signature. Without an ssh-agent, without a key of theirs in it, it makes the change unsigned and
// says so; a control node older than 0.69, which does not prepare, makes it at once (its answer is
// then the change's).
func signedDo(ctx context.Context, c *agent.AdminClient, method, path string, in, out any) error {
	signers, done, err := sshsig.AgentSigners()
	defer done()
	if err != nil || len(signers) == 0 {
		why := "no ssh-agent (SSH_AUTH_SOCK is not set: with sudo, keep it with sudo --preserve-env=SSH_AUTH_SOCK)"
		switch {
		case err != nil:
			why = "the ssh-agent does not answer: " + err.Error()
		case os.Getenv("SSH_AUTH_SOCK") != "":
			why = "the ssh-agent holds no key"
		}
		return passkeyOrUnsigned(ctx, c, method, path, in, out, why)
	}
	var raw json.RawMessage
	if err := c.DoWith(ctx, method, path, http.Header{api.HeaderChange: {"prepare"}}, in, &raw); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	var prep api.ChangeToSign
	if json.Unmarshal(raw, &fields) != nil || fields["change"] == nil || json.Unmarshal(raw, &prep) != nil {
		// An older control node made the change: raw is its answer.
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}
	if len(prep.Change.Ops) == 0 { // nothing of the rights changes: nothing to sign
		return c.Do(ctx, method, path, in, out)
	}
	var signer ssh.Signer
	for _, s := range signers {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
		if slices.Contains(prep.Keys, line) {
			signer = s
			break
		}
	}
	if signer == nil {
		return signWithPasskey(ctx, c, method, path, in, out, prep.Change,
			"no key in ssh-agent is yours in this network (ento admin person key add)")
	}
	for _, op := range prep.Change.Ops {
		fmt.Fprintf(os.Stderr, "signing with %s: %s\n", shortKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))), api.DescribeOp(op))
	}
	if strings.HasPrefix(signer.PublicKey().Type(), "sk-") {
		fmt.Fprintln(os.Stderr, "touch your security key")
	}
	msg, _ := json.Marshal(prep.Change)
	sig, err := sshsig.Sign(signer, api.ChangeNamespace, msg)
	if err != nil {
		return fmt.Errorf("signing the change: %w", err)
	}
	b, _ := json.Marshal(api.SignedChange{Change: prep.Change, Signature: string(sig)})
	return c.DoWith(ctx, method, path, http.Header{api.HeaderChangeSignature: {base64.StdEncoding.EncodeToString(b)}}, in, out)
}

// passkeyOrUnsigned makes a change of rights signed with the person's passkey where it can (0.70),
// or unsigned, saying why, once the control node says it is one (it prepares it: an older control
// node, or a request that changes no rights, is made at once).
func passkeyOrUnsigned(ctx context.Context, c *agent.AdminClient, method, path string, in, out any, why string) error {
	var raw json.RawMessage
	if err := c.DoWith(ctx, method, path, http.Header{api.HeaderChange: {"prepare"}}, in, &raw); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	var prep api.ChangeToSign
	if json.Unmarshal(raw, &fields) != nil || fields["change"] == nil || json.Unmarshal(raw, &prep) != nil {
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}
	if len(prep.Change.Ops) == 0 {
		return c.Do(ctx, method, path, in, out)
	}
	return signWithPasskey(ctx, c, method, path, in, out, prep.Change, why)
}

// signWithPasskey has the person sign change with their passkey, on their device's own sign-in
// page, and makes it with that signature; where the network signs nothing so (an outside sign-in),
// or the person does not, it makes it unsigned and says why.
func signWithPasskey(ctx context.Context, c *agent.AdminClient, method, path string, in, out any, change api.Change, why string) error {
	unsigned := func(more string) error {
		fmt.Fprintln(os.Stderr, "unsigned: "+why+more+": the co-signers will not count this change once they check")
		return c.Do(ctx, method, path, in, out)
	}
	var start api.ChangeSignStart
	if err := c.Do(ctx, "POST", api.PathChangeSign, api.ChangeSignRequest{Change: change}, &start); err != nil {
		if st := agent.HTTPStatus(err); st == 404 || st == 405 || st == 501 {
			return unsigned("")
		}
		return unsigned("; no passkey either: " + err.Error())
	}
	for _, op := range change.Ops {
		fmt.Fprintf(os.Stderr, "to sign with your passkey: %s\n", api.DescribeOp(op))
	}
	fmt.Fprintf(os.Stderr, "open %s in a browser on this device, and sign it there (Ctrl-C: do not make it)\n", start.URL)
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		var st api.ChangeSignStatus
		if err := c.Do(ctx, "GET", api.PathChangeSign+"/"+start.ID+"?wait=25", nil, &st); err != nil {
			return err
		}
		switch {
		case st.Signed != nil:
			b, _ := json.Marshal(st.Signed)
			fmt.Fprintln(os.Stderr, "signed with your passkey")
			return c.DoWith(ctx, method, path, http.Header{api.HeaderChangeSignature: {base64.StdEncoding.EncodeToString(b)}}, in, out)
		case st.Done:
			return fmt.Errorf("not signed: %s", st.Refused)
		}
	}
	return errors.New("not signed within 15 minutes: nothing was changed")
}
