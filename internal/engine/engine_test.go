package engine

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		members []Location
		want    Classification
	}{
		{"same vault", []Location{
			{AccountID: "1", VaultID: "aws:1:us-east-1"}, {AccountID: "1", VaultID: "aws:1:us-east-1"}}, SameVault},
		{"cross region", []Location{
			{AccountID: "1", VaultID: "aws:1:us-east-1"}, {AccountID: "1", VaultID: "aws:1:us-west-2"}}, CrossRegion},
		{"cross account wins over region", []Location{
			{AccountID: "1", VaultID: "aws:1:us-east-1"}, {AccountID: "2", VaultID: "aws:2:us-west-2"}}, CrossAccount},
	}
	for _, c := range cases {
		if got := Classify(c.members); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// An empty value has nothing to compare, and every empty value hashes alike.
func TestEmptyValueIsAlwaysSuppressed(t *testing.T) {
	e := New(Config{}) // no filters at all
	if e.Add(Row{Digest: DigestOf("x"), Length: 0, Entropy: 0}) {
		t.Fatal("an empty value was accepted with no filters set")
	}
	_, suppressed, _ := e.Counts()
	if suppressed != 1 {
		t.Errorf("suppressed = %d, want 1: the summary must account for it", suppressed)
	}
}

func TestFiltersSuppressAndCount(t *testing.T) {
	e := New(Config{MinLength: 4, MinEntropy: 3})
	for _, row := range []Row{
		{Digest: DigestOf("a"), Length: 3, Entropy: 4},  // too short
		{Digest: DigestOf("b"), Length: 40, Entropy: 1}, // too uniform
		{Digest: DigestOf("c"), Length: 40, Entropy: 5}, // accepted
	} {
		e.Add(row)
	}
	added, suppressed, buckets := e.Counts()
	if added != 3 || suppressed != 2 || buckets != 1 {
		t.Errorf("added=%d suppressed=%d buckets=%d, want 3/2/1", added, suppressed, buckets)
	}
}

// DigestOf is a stand-in for hasher output; the engine only needs a key.
func DigestOf(s string) (d [32]byte) {
	copy(d[:], s)
	return d
}
