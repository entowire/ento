package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"entowire.com/ento/internal/agent"
	"entowire.com/ento/internal/api"
)

// adminPersonCmd: ento admin person key add|list|remove (0.69): the SSH keys people sign changes of
// rights with (constitution 2.1, 8.4).
func adminPersonCmd(ctx context.Context, c *agent.AdminClient, args []string) error {
	const usage = "usage: ento admin person key list | add PERSON KEY|FILE | remove PERSON KEY|FILE (PERSON: e-mail, user name or subject)"
	what, args := sub(args)
	op, args := sub(args)
	if what != "key" {
		return errors.New(usage)
	}
	switch op {
	case "list":
		var keys []api.PersonKey
		if err := c.Do(ctx, "GET", api.PathPersonKeys, nil, &keys); err != nil {
			return personKeysErr(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PERSON\tKEY\tHARDWARE\tADDED")
		for _, k := range keys {
			hw := "yes"
			if !k.Hardware {
				hw = "NO: in a file"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s by %s\n", k.Name, shortKey(k.Key), hw, k.CreatedAt, k.CreatedBy)
		}
		return tw.Flush()
	case "add", "remove":
		if len(args) != 2 {
			return errors.New(usage)
		}
		key := args[1]
		if b, err := os.ReadFile(key); err == nil { // a .pub file
			key = strings.TrimSpace(string(b))
		}
		req := api.AddPersonKeyRequest{Person: args[0], Key: key}
		if op == "remove" {
			if err := signedDo(ctx, c, "DELETE", api.PathPersonKeys, req, nil); err != nil {
				return personKeysErr(err)
			}
			fmt.Printf("%s no longer signs with %s\n", args[0], shortKey(key))
			return nil
		}
		var k api.PersonKey
		if err := signedDo(ctx, c, "POST", api.PathPersonKeys, req, &k); err != nil {
			return personKeysErr(err)
		}
		fmt.Printf("%s signs changes of rights with %s\n", k.Name, shortKey(k.Key))
		if k.Warning != "" {
			fmt.Fprintln(os.Stderr, "WARNING: "+k.Warning)
		}
		return nil
	}
	return errors.New(usage)
}

func personKeysErr(err error) error {
	if st := agent.HTTPStatus(err); st == 404 && strings.Contains(err.Error(), "page not found") || st == 405 {
		return errors.New("the control plane has no people's keys (older than ento 0.69)")
	}
	return err
}

// shortKey is a key's type and the end of its key.
func shortKey(key string) string {
	f := strings.Fields(key)
	if len(f) < 2 {
		return key
	}
	k := f[1]
	if len(k) > 16 {
		k = "..." + k[len(k)-16:]
	}
	return f[0] + " " + k
}
