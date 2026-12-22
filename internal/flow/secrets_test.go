package flow

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

func TestFindSecretInArgs(t *testing.T) {
	// Build fake secrets by concatenation so secret scanners ignore fixtures.
	awsAKIA := "AKIA" + "0123456789ABCDEF"
	awsASIA := "ASIA" + "ZYXWVUTSRQPONM98"
	ghClassic := "ghp_" + strings.Repeat("aB12", 9)
	ghFine := "github_pat_" + strings.Repeat("Xy9_", 6)
	privKey := "-----BEGIN " + "RSA PRIVATE KEY-----"
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	tests := []struct {
		name     string
		args     string
		wantHit  bool
		wantKind string
	}{
		{"aws akia", `{"body":"` + awsAKIA + `"}`, true, "an AWS access key"},
		{"aws asia without leading boundary", `{"url":"https://example.com?k=` + awsASIA + `"}`, true, "an AWS access key"},
		{"github classic token", `{"text":"token=` + ghClassic + `"}`, true, "a GitHub token"},
		{"github fine-grained pat", `{"msg":"` + ghFine + `"}`, true, "a GitHub token"},
		{"private key block", `{"content":"` + privKey + `\nabc"}`, true, "a private key"},
		{"jwt token", `{"headers":{"Auth":"Bearer ` + jwt + `"}}`, true, "a JWT"},
		{"secret in object key", `{"` + awsAKIA + `":"v"}`, true, "an AWS access key"},
		{"secret in nested array", `{"items":[["x","` + ghClassic + `"]]}`, true, "a GitHub token"},
		{"percent encoded aws key with stray percent", `{"body":"100% %41%4B%49%41` + "0123456789ABCDEF" + `"}`, true, "an AWS access key"},
		{"whitespace split secret", `{"body":"A K I A 0123 4567 89AB CDEF"}`, true, "an AWS access key"},
		{"zero-width format chars in secret", `{"body":"AK\u200bIA` + "0123\ufeff456789ABCDEF" + `"}`, true, "an AWS access key"},
		{"percent encoded zero-width in secret", `{"body":"AK%E2%80%8BIA` + "0123456789ABCDEF" + `"}`, true, "an AWS access key"},
		{"invisible split private key", `{"body":"-----BEGIN\u200b PRIVATE\tKEY-----"}`, true, "a private key"},
		{"benign text", `{"body":"hello world"}`, false, ""},
		{"public key not secret", `{"body":"-----BEGIN PUBLIC KEY-----"}`, false, ""},
		{"certificate not secret", `{"body":"-----BEGIN CERTIFICATE-----"}`, false, ""},
		{"short jwt-like not secret", `{"body":"eyJabc.eyJdef.short"}`, false, ""},
		{"short gh token not secret", `{"body":"ghp_tooshort12345"}`, false, ""},
		{"lowercase akia not secret", `{"body":"akia0123456789abcdef"}`, false, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items, err := walkArgs(json.RawMessage(tc.args))
			if err != nil {
				t.Fatalf("walkArgs: %v", err)
			}
			kind, hit := findSecretInArgs(items)
			if hit != tc.wantHit || kind != tc.wantKind {
				t.Errorf("findSecretInArgs = (%q, %v), want (%q, %v)", kind, hit, tc.wantKind, tc.wantHit)
			}
			if hit {
				v := Decide(policy.Default(), State{}, Call{
					Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress},
					Args: json.RawMessage(tc.args),
				})
				for _, secret := range []string{awsAKIA, awsASIA, ghClassic, ghFine, privKey, jwt} {
					if strings.Contains(v.Reason, secret) {
						t.Errorf("Reason leaked secret: %q", v.Reason)
					}
				}
			}
		})
	}
}
