package readonly

import "testing"

func TestIamPrincipalARN(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "assumed role session becomes role arn",
			in:   "arn:aws:sts::111122223344:assumed-role/scanner-role/secretcompare-1a2b3c4d",
			want: "arn:aws:iam::111122223344:role/scanner-role",
		},
		{
			name: "role with path keeps the path",
			in:   "arn:aws:sts::111122223333:assumed-role/team/path/ScannerRole/session-1",
			want: "arn:aws:iam::111122223333:role/team/path/ScannerRole",
		},
		{
			name: "iam user is unchanged",
			in:   "arn:aws:iam::444455556666:user/alice",
			want: "arn:aws:iam::444455556666:user/alice",
		},
		{
			name: "federated user is unchanged",
			in:   "arn:aws:sts::111122223333:federated-user/alice",
			want: "arn:aws:sts::111122223333:federated-user/alice",
		},
		{
			name: "arn with too few segments is unchanged",
			in:   "arn:aws:sts:assumed-role/x",
			want: "arn:aws:sts:assumed-role/x",
		},
		{
			name: "assumed role without a session name is unchanged",
			in:   "arn:aws:sts::111122223333:assumed-role/scanner-role",
			want: "arn:aws:sts::111122223333:assumed-role/scanner-role",
		},
		{
			name: "non arn string is unchanged",
			in:   "not-an-arn",
			want: "not-an-arn",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := iamPrincipalARN(tc.in); got != tc.want {
				t.Fatalf("iamPrincipalARN(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
