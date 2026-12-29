package istiostate

import (
	"reflect"
	"testing"
)

func TestMatchConditionsNameFieldsButNeverValues(t *testing.T) {
	str := func(kind string) map[string]any { return map[string]any{kind: "s3cret"} }
	got := MatchConditions([]any{
		map[string]any{
			"name": "s3cret", "ignoreUriCase": true, "uri": str("prefix"), "method": str("exact"),
			"headers":         map[string]any{"x-canary": str("exact"), "x-any": map[string]any{}},
			"withoutHeaders":  map[string]any{"cookie": str("regex")},
			"queryParams":     map[string]any{"token": str("exact")},
			"sourceLabels":    map[string]any{"app": "s3cret"},
			"sourceNamespace": "s3cret", "port": int64(80), "gateways": []any{"s3cret"},
		},
		map[string]any{"sniHosts": []any{"s3cret"}},
		map[string]any{},
		"not a block",
	})
	want := [][]string{
		{"gateways", "headers[x-any] present", "headers[x-canary] exact", "method exact", "port", "queryParams[token] exact",
			"sourceLabels[app]", "sourceNamespace", "uri prefix", "withoutHeaders[cookie] regex"},
		{"sniHosts"},
		{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
