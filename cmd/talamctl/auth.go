package main

import (
	"flag"
	"fmt"
	"os"
	"slices"

	"github.com/nirvanagit/talam/internal/apiauth"
)

const authUsage = `talamctl auth token -out FILE -roles R,... -clusters C,...

Creates an API token for one person or system. The token goes to FILE (mode
0600). The entry printed on stdout holds only its hash: store it in the
talam-api-tokens Secret under the principal's name, which is what the audit
trail shows. Every role but alerter can read.

Roles:
  viewer    read only
  approver  approve and reject proposals
  applier   claim approved proposals and report outcomes
  alerter   send alerts to be diagnosed, and nothing else

-clusters '*' means every cluster.`

func authCmd(args []string) {
	if len(args) == 0 || args[0] != "token" {
		fmt.Fprintln(os.Stderr, authUsage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("auth token", flag.ExitOnError)
	out := fs.String("out", "", "file to write the token to")
	roles := fs.String("roles", "", "comma-separated roles: viewer, approver, applier, alerter")
	clusters := fs.String("clusters", "", "comma-separated cluster names, or '*'")
	_ = fs.Parse(args[1:])
	need(*out != "", "-out is required: the token is never printed")
	cs := splitList(*clusters)
	need(len(cs) > 0, "-clusters is required ('*' for all)")
	var rs []apiauth.Role
	for _, r := range splitList(*roles) {
		need(slices.Contains(apiauth.Roles, apiauth.Role(r)), "unknown role "+r)
		rs = append(rs, apiauth.Role(r))
	}
	need(len(rs) > 0, "-roles is required")
	token, hash, err := apiauth.NewToken()
	fatalIf(err)
	writeNew(*out, []byte(token+"\n"), 0o600)
	fmt.Print(apiauth.Entry(rs, cs, hash))
}
