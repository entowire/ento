package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"entowire.com/ento/internal/agent"
	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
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
		return c.Do(ctx, method, path, in, out)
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
		fmt.Fprintln(os.Stderr, "unsigned: no key in ssh-agent is yours in this network (ento admin person key add): the co-signers will not count this change once they check")
		return c.Do(ctx, method, path, in, out)
	}
	for _, op := range prep.Change.Ops {
		fmt.Fprintf(os.Stderr, "signing with %s: %s\n", shortKey(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))), describeOp(op))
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

// describeOp is what a change does, for the person who signs it.
func describeOp(op api.ChangeOp) string {
	verb := map[string]string{api.ChangeSet: "set", api.ChangeRemove: "remove"}[op.Op]
	if verb == "" {
		verb = op.Op
	}
	switch op.Kind {
	case signed.KindRule:
		var r api.RightsRule
		if json.Unmarshal(op.Body, &r) == nil {
			ports := "all"
			if len(r.Ports) > 0 {
				ports = strings.Join(r.Ports, ",")
			}
			verb = map[string]string{api.ChangeSet: "add", api.ChangeRemove: "remove"}[op.Op]
			s := fmt.Sprintf("%s rule %s -> %s %s", verb, r.Source, r.Destination, ports)
			if len(r.Posture) > 0 {
				s += " posture " + strings.Join(r.Posture, ",")
			}
			return s
		}
	case signed.KindDevice:
		var d api.DeviceLeaf
		if json.Unmarshal(op.Body, &d) == nil {
			return fmt.Sprintf("%s device %s (%s): groups %s, approved %v, suspended %v", verb, d.Address, shortKey("key "+d.Key),
				strings.Join(d.Groups, ","), d.Approved, d.Suspended)
		}
	case signed.KindRoute:
		var r api.RightsRoute
		if json.Unmarshal(op.Body, &r) == nil {
			if op.Op == api.ChangeRemove {
				return "remove route " + r.Name
			}
			what := strings.Join(r.Networks, ",")
			if r.Exit {
				what = "exit"
			}
			return fmt.Sprintf("set route %s: %s", r.Name, what)
		}
	case signed.KindInvite:
		var o api.InvitationOp
		if json.Unmarshal(op.Body, &o) == nil {
			return fmt.Sprintf("make an invitation: groups %s, approve %v, admin %v, for %ds", strings.Join(o.Groups, ","), o.Approve, o.Admin, o.TTL)
		}
	case signed.KindPerson:
		var x api.PersonLeaf
		if json.Unmarshal(op.Body, &x) == nil {
			return fmt.Sprintf("%s the keys of %s: %d key(s)", verb, x.Subject, len(x.Keys))
		}
	}
	return verb + " " + op.Kind + " " + string(op.Body)
}
