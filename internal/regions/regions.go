// Package regions enumerates the AWS regions an account has enabled.
//
// A compiled list cannot know whether an account has opted into a region, and
// goes stale when AWS launches one. Asking the account is both current and
// accurate.
package regions

import (
	"context"
	"errors"
	"sort"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// Describer is the slice of EC2 used here: one read-only call.
type Describer interface {
	DescribeRegions(ctx context.Context, params *ec2.DescribeRegionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
}

// enabled are the opt-in states in which a region can be used.
var enabled = map[string]bool{
	"opt-in-not-required": true,
	"opted-in":            true,
}

// Enabled returns the regions the account can use, sorted.
//
// Regions the account has not opted into are excluded: scanning them would only
// yield access errors for infrastructure that does not exist.
func Enabled(ctx context.Context, d Describer) ([]string, error) {
	out, err := d.DescribeRegions(ctx, &ec2.DescribeRegionsInput{
		// Without this the response omits opt-in regions entirely.
		AllRegions: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}

	var names []string
	for _, r := range out.Regions {
		name := aws.ToString(r.RegionName)
		status := aws.ToString(r.OptInStatus)
		if status == "not-opted-in" {
			continue
		}
		if name == "" || !enabled[status] {
			return nil, errors.New("incomplete DescribeRegions response")
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, errors.New("DescribeRegions returned no enabled regions")
	}
	sort.Strings(names)
	return names, nil
}
