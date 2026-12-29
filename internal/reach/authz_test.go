package reach

import (
	"testing"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

type (
	ap  = istiostate.AuthorizationPolicy
	rl  = istiostate.AuthzRule
	src = istiostate.AuthzSource
)

func from(s ...src) rl { return rl{From: s} }

func TestAuthorize(t *testing.T) {
	web := caller{"shop", "web", true}
	nobody := caller{}
	nsShop := from(src{Namespaces: []string{"shop"}})
	notShop := from(src{NotNamespaces: []string{"shop"}})
	paths := rl{HTTPOnly: []string{"to.operation.paths"}, To: []istiostate.PortCondition{{}}, ToHTTPOnly: [][]string{{"to.operation.paths"}}}
	principals := func(p string) []rl { return []rl{from(src{Principals: []string{p}})} }
	notPrincipals := func(p string) []rl { return []rl{from(src{NotPrincipals: []string{p}})} }
	for name, tc := range map[string]struct {
		policies []*ap
		caller   caller
		tcp      bool
		want     string
	}{
		"no policy":             {nil, web, false, mesh.AccessOpen},
		"allow nothing":         {[]*ap{{}}, web, false, mesh.AccessBlocked},
		"allow everything":      {[]*ap{{Rules: []rl{{}}}}, nobody, false, mesh.AccessOpen},
		"allow namespace":       {[]*ap{{Rules: []rl{nsShop}}}, web, false, mesh.AccessOpen},
		"allow needs identity":  {[]*ap{{Rules: []rl{nsShop}}}, nobody, false, mesh.AccessBlocked},
		"deny namespace":        {[]*ap{{Action: "DENY", Rules: []rl{nsShop}}}, web, false, mesh.AccessBlocked},
		"deny by identity only": {[]*ap{{Action: "DENY", Rules: []rl{nsShop}}}, nobody, false, mesh.AccessOpen},
		"deny all but shop":     {[]*ap{{Action: "DENY", Rules: []rl{notShop}}}, web, false, mesh.AccessOpen},
		"deny all but, nobody":  {[]*ap{{Action: "DENY", Rules: []rl{notShop}}}, nobody, false, mesh.AccessBlocked},
		"deny beats allow":      {[]*ap{{Rules: []rl{{}}}, {Action: "DENY", Rules: []rl{nsShop}}}, web, false, mesh.AccessBlocked},
		"any principal":         {[]*ap{{Rules: []rl{from(src{Principals: []string{"*"}})}}}, web, false, mesh.AccessOpen},
		"any principal, nobody": {[]*ap{{Rules: []rl{from(src{Principals: []string{"*"}})}}}, nobody, false, mesh.AccessBlocked},
		"principal suffix":      {[]*ap{{Rules: []rl{from(src{Principals: []string{"*/sa/web"}})}}}, web, false, mesh.AccessOpen},
		"other principal":       {[]*ap{{Rules: []rl{from(src{Principals: []string{"cluster.local/ns/shop/sa/cart"}})}}}, web, false, mesh.AccessBlocked},
		"other trust domain":    {[]*ap{{Rules: []rl{from(src{Principals: []string{"corp/ns/shop/sa/web"}})}}}, web, false, mesh.AccessLimited},
		"deny other trust domain": {[]*ap{{Action: "DENY", Rules: []rl{from(src{Principals: []string{"corp/ns/shop/sa/web"}})}}}, web, false,
			mesh.AccessLimited},
		"service account":                     {[]*ap{{Namespace: "shop", Rules: []rl{from(src{ServiceAccounts: []string{"web"}})}}}, web, false, mesh.AccessOpen},
		"service account abroad":              {[]*ap{{Namespace: "data", Rules: []rl{from(src{ServiceAccounts: []string{"web"}})}}}, web, false, mesh.AccessBlocked},
		"every field must match":              {[]*ap{{Rules: []rl{from(src{Namespaces: []string{"shop"}, NotPrincipals: []string{"*/sa/web"}})}}}, web, false, mesh.AccessBlocked},
		"any source may match":                {[]*ap{{Rules: []rl{from(src{Namespaces: []string{"x"}}, src{Namespaces: []string{"sh*"}})}}}, web, false, mesh.AccessOpen},
		"address":                             {[]*ap{{Rules: []rl{from(src{Other: []string{"from.source.ipBlocks"}})}}}, web, false, mesh.AccessLimited},
		"path":                                {[]*ap{{Rules: []rl{paths}}}, web, false, mesh.AccessLimited},
		"path on TCP":                         {[]*ap{{Rules: []rl{paths}}}, web, true, mesh.AccessBlocked},
		"deny path":                           {[]*ap{{Action: "DENY", Rules: []rl{paths}}}, web, false, mesh.AccessLimited},
		"deny path on TCP":                    {[]*ap{{Action: "DENY", Rules: []rl{paths}}}, web, true, mesh.AccessBlocked},
		"other port":                          {[]*ap{{Rules: []rl{{To: []istiostate.PortCondition{{Ports: []string{"9"}}}}}}}, web, false, mesh.AccessBlocked},
		"when port":                           {[]*ap{{Rules: []rl{{WhenPort: istiostate.PortCondition{Ports: []string{"80"}}}}}}, web, false, mesh.AccessOpen},
		"when something":                      {[]*ap{{Rules: []rl{{WhenOther: []string{"when source.ip"}}}}}, web, false, mesh.AccessLimited},
		"external authorizer":                 {[]*ap{{Action: "CUSTOM", Rules: []rl{{}}}}, web, false, mesh.AccessLimited},
		"any account of another trust domain": {[]*ap{{Rules: principals("corp.example/*")}}, web, false, mesh.AccessLimited},
		"trust domain prefix":                 {[]*ap{{Rules: principals("corp*")}}, web, false, mesh.AccessLimited},
		"trust domain suffix":                 {[]*ap{{Rules: principals("*.example/ns/shop/sa/web")}}, web, false, mesh.AccessLimited},
		"other trust domain and account":      {[]*ap{{Rules: principals("corp.example/ns/data/*")}}, web, false, mesh.AccessBlocked},
		"mesh's own trust domain":             {[]*ap{{Rules: principals("cluster.local/*")}}, web, false, mesh.AccessOpen},
		"deny all but a trust domain":         {[]*ap{{Action: "DENY", Rules: notPrincipals("corp.example/*")}}, web, false, mesh.AccessLimited},
		"deny when namespace, nobody":         {[]*ap{{Action: "DENY", Rules: []rl{{WhenSource: []src{{Namespaces: []string{"shop"}}}}}}}, nobody, false, mesh.AccessOpen},
		"deny when namespace":                 {[]*ap{{Action: "DENY", Rules: []rl{{WhenSource: []src{{Namespaces: []string{"shop"}}}}}}}, web, false, mesh.AccessBlocked},
		"deny trust domains, nobody":          {[]*ap{{Action: "DENY", Rules: []rl{from(src{Other: []string{"from.source.trustDomains"}, NeedsIdentity: true})}}}, nobody, false, mesh.AccessOpen},
		"path on another port only": {[]*ap{{Rules: []rl{{HTTPOnly: paths.HTTPOnly, To: []istiostate.PortCondition{{Ports: []string{"9"}}, {Ports: []string{"80"}}},
			ToHTTPOnly: [][]string{{"to.operation.paths"}, nil}}}}}, web, false, mesh.AccessOpen},
		"token on another source only": {[]*ap{{Rules: []rl{from(src{HTTPOnly: []string{"from.source.requestPrincipals"}}, src{Namespaces: []string{"shop"}})}}}, web, false, mesh.AccessOpen},
		"token":                        {[]*ap{{Rules: []rl{from(src{HTTPOnly: []string{"from.source.requestPrincipals"}})}}}, web, false, mesh.AccessLimited},
		"audit":                        {[]*ap{{Action: "AUDIT", Rules: []rl{{}}}}, web, false, mesh.AccessOpen},
	} {
		if got := authorize(tc.policies, tc.caller, "80", tc.tcp); got.Verdict != tc.want || got.Why == "" {
			t.Errorf("%s: got %+v, want %s", name, got, tc.want)
		}
	}
}
