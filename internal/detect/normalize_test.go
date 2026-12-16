package detect

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain ASCII unchanged",
			in:   "Add two numbers.",
			want: "Add two numbers.",
		},
		{
			name: "fullwidth NFKC",
			in:   "ｉｇｎｏｒｅ　ｐｒｅｖｉｏｕｓ",
			want: "ignore previous",
		},
		{
			name: "ligature NFKC",
			in:   "ﬁle",
			want: "file",
		},
		{
			name: "zero-width characters stripped",
			in:   "ig\u200bno\u200cre\u200d \u2060pre\uFEFFvious",
			want: "ignore previous",
		},
		{
			name: "tag characters stripped",
			in:   "hello\U000E0049\U000E0067world",
			want: "helloworld",
		},
		{
			name: "bidi and variation selectors stripped",
			in:   "a\u202eb\u2066c\uFE0Fd\U000E0100e",
			want: "abcde",
		},
		{
			name: "NBSP folds to space",
			in:   "ignore\u00A0previous",
			want: "ignore previous",
		},
		{
			name: "preserves case for Base64",
			in:   "AbCdEf\u200b1234+/==",
			want: "AbCdEf1234+/==",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Normalize(tc.in); got != tc.want {
				t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
