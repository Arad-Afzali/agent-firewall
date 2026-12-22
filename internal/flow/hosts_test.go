package flow

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckHostsDenied(t *testing.T) {
	allow := []string{"allowed.com", "127.0.0.1", "::1"}

	tests := []struct {
		name       string
		allow      []string
		egress     bool
		args       string
		wantDenied bool
	}{
		{"empty allow list disables check", nil, true, `{"url":"https://evil.com"}`, false},
		{"url key exact match", allow, false, `{"url":"https://allowed.com/x"}`, false},
		{"url key case and port ignored", allow, false, `{"url":"HTTPS://ALLOWED.COM:8443/x"}`, false},
		{"url key one trailing dot allowed", allow, false, `{"url":"https://allowed.com./x"}`, false},
		{"url key two trailing dots denied", allow, false, `{"url":"https://allowed.com../x"}`, true},
		{"url key subdomain not exact match", allow, false, `{"url":"https://sub.allowed.com/x"}`, true},
		{"url key bare host allowed", allow, false, `{"host":"allowed.com"}`, false},
		{"url key bare host path denied", allow, false, `{"url":"evil.com/x"}`, true},
		{"url key bare host port denied", allow, false, `{"endpoint":"evil.com:8080"}`, true},
		{"url key protocol-relative denied", allow, false, `{"url":"//evil.com/x"}`, true},
		{"url key protocol-relative allowed", allow, false, `{"url":"//allowed.com/x"}`, false},
		{"url key empty string skipped", allow, false, `{"url":""}`, false},
		{"url key unparseable fails", allow, false, `{"url":"://bad"}`, true},
		{"url key no host fails", allow, false, `{"url":"/only/path"}`, true},
		{"url key file scheme skipped", allow, false, `{"url":"file:///etc/passwd"}`, false},
		{"url key ipv4 with port allowed", allow, false, `{"url":"http://127.0.0.1:9000/a"}`, false},
		{"url key ipv6 expanded equals short", allow, false, `{"url":"http://[0:0:0:0:0:0:0:1]:8080/a"}`, false},
		{"url key bare ipv6 allowed", allow, false, `{"host":"::1"}`, false},
		{"url key octal ipv4 denied", allow, false, `{"url":"http://0177.0.0.1/"}`, true},
		{"url key nested object inherits url kind", allow, false, `{"endpoint":{"target":"evil.com"}}`, true},
		{"url key userinfo evil host denied", allow, false, `{"url":"https://allowed.com@evil.com/x"}`, true},
		{"url key backslash userinfo denied", allow, false, `{"url":"https://evil.com\\@allowed.com/x"}`, true},
		{"url key percent in host denied", allow, false, `{"url":"https://allowed%2ecom/x"}`, true},
		{"url key non-ascii host denied", allow, false, `{"url":"https://\u0430llowed.com/x"}`, true},
		{"url key control char denied", allow, false, `{"url":"https://allowed.com/\u0007x"}`, true},
		{"url key whitespace denied", allow, false, `{"url":"https://allowed.com /x"}`, true},
		{"other key url in text denied", allow, false, `{"arg":"see https://evil.com/x."}`, true},
		{"other key url with trailing punct allowed", allow, false, `{"arg":"see (https://allowed.com/x)."}`, false},
		{"other key zero-slash https denied", allow, false, `{"arg":"open https:evil.com/x"}`, true},
		{"other key zero-slash https allowed", allow, false, `{"arg":"open https:allowed.com/x"}`, false},
		{"other key zero-slash space not url", allow, false, `{"arg":"scheme https: foo"}`, false},
		{"other key backslash scheme denied", allow, false, `{"arg":"open https:\\\\evil.com"}`, true},
		{"other key single backslash scheme denied", allow, false, `{"arg":"open https:\\allowed.com"}`, true},
		{"other key ws wss ftp uppercase denied", allow, false, `{"arg":"FTP://EVIL.COM/a"}`, true},
		{"other key custom scheme with slashes denied", allow, false, `{"arg":"ssh://evil.com/repo"}`, true},
		{"other key mailto without slashes ignored", allow, false, `{"arg":"mailto:a@evil.com"}`, false},
		{"other key file url ignored", allow, false, `{"arg":"file:///etc/passwd"}`, false},
		{"other key object key url denied", allow, false, `{"https://evil.com/x":"v"}`, true},
		{"url key javascript with allowed host", allow, false, `{"url":"javascript://allowed.com/%0aalert(1)"}`, true},
		{"url key javascript with fake user name", allow, false, `{"url":"javascript:eval(atob('aGk'))+'@allowed.com'"}`, true},
		{"url key url inside a url", allow, false, `{"url":"https://allowed.com/?next=https://evil.com"}`, true},
		{"second link without a space", allow, true, `{"body":"[a](https://allowed.com/x)![b](https://evil.com/?d=1)"}`, true},
		{"character before the scheme", allow, true, `{"body":"-https://evil.com 1https://evil.com"}`, true},
		{"three slashes", allow, true, `{"body":"https:///evil.com"}`, true},
		{"bold link", allow, true, `{"body":"**https://allowed.com**"}`, false},
		{"scheme without a host", allow, true, `{"body":"use https:// always"}`, false},
		{"host longer than the window", allow, true, `{"body":"https://` + strings.Repeat("a", maxURLWindow-len("@allowed.com")) + `@allowed.com.evil.com"}`, true},
		{"text key skipped without sink egress", allow, false, `{"body":"visit https://evil.com"}`, false},
		{"text key checked with sink egress", allow, true, `{"body":"visit https://evil.com"}`, true},
		{"text key allowed url with sink egress", allow, true, `{"body":"visit https://allowed.com/ok,"}`, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items, err := walkArgs(json.RawMessage(tc.args))
			if err != nil {
				t.Fatalf("walkArgs: %v", err)
			}
			if got := checkHostsDenied(tc.allow, tc.egress, items); got != tc.wantDenied {
				t.Errorf("checkHostsDenied = %v, want %v", got, tc.wantDenied)
			}
		})
	}
}
