package regions

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type fakeDescriber struct {
	out   *ec2.DescribeRegionsOutput
	err   error
	calls int
	in    *ec2.DescribeRegionsInput
}

func (f *fakeDescriber) DescribeRegions(_ context.Context, in *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	f.calls++
	f.in = in
	return f.out, f.err
}

func r(name, optIn string) types.Region {
	return types.Region{RegionName: aws.String(name), OptInStatus: aws.String(optIn)}
}

// The point of asking the account: a region it has not opted into must not be
// scanned, and one it has must not be missed by a stale built-in list.
func TestEnabledFollowsTheAccountsOwnOptIns(t *testing.T) {
	d := &fakeDescriber{out: &ec2.DescribeRegionsOutput{Regions: []types.Region{
		r("us-west-2", "opt-in-not-required"),
		r("ap-southeast-7", "opted-in"),
		r("mx-central-1", "not-opted-in"),
	}}}
	got, err := Enabled(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "ap-southeast-7" || got[1] != "us-west-2" {
		t.Fatalf("regions = %v, want only the two usable ones, sorted", got)
	}
	if !aws.ToBool(d.in.AllRegions) {
		t.Error("AllRegions not requested: opt-in regions would be omitted from the response")
	}
}

func TestEnabledSurfacesFailure(t *testing.T) {
	d := &fakeDescriber{err: errors.New("AccessDenied")}
	if _, err := Enabled(context.Background(), d); err == nil {
		t.Fatal("a denied call must surface, so the caller can fall back loudly")
	}

	empty := &fakeDescriber{out: &ec2.DescribeRegionsOutput{Regions: []types.Region{r("x", "not-opted-in")}}}
	if _, err := Enabled(context.Background(), empty); err == nil {
		t.Fatal("an empty list is an error, not an instruction to scan nothing")
	}
}

func TestIncompleteInventory(t *testing.T) {
	for _, bad := range []types.Region{r("", "opted-in"), r("us-east-2", "")} {
		d := &fakeDescriber{out: &ec2.DescribeRegionsOutput{Regions: []types.Region{r("us-east-1", "opt-in-not-required"), bad}}}
		if _, err := Enabled(context.Background(), d); err == nil {
			t.Error("unresolved region silently dropped")
		}
	}
}
