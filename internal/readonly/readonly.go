// Package readonly proves, per account, that the scanning role cannot mutate.
//
// The binary links no write API, so this is a second, independent line of
// defence: it asks IAM whether any mutating action would be permitted to the
// role the tool is actually running as.
package readonly

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// MutatingActions is the set of Secrets Manager write actions that must be denied.
var MutatingActions = []string{
	"secretsmanager:CreateSecret",
	"secretsmanager:PutSecretValue",
	"secretsmanager:UpdateSecret",
	"secretsmanager:UpdateSecretVersionStage",
	"secretsmanager:DeleteSecret",
	"secretsmanager:RestoreSecret",
	"secretsmanager:ReplicateSecretToRegions",
	"secretsmanager:RemoveRegionsFromReplication",
	"secretsmanager:StopReplicationToReplica",
	"secretsmanager:TagResource",
	"secretsmanager:UntagResource",
	"secretsmanager:RotateSecret",
	"secretsmanager:CancelRotateSecret",
}

// Result is the read-only verdict for one account.
type Result struct {
	AccountID string   `json:"account_id"`
	Principal string   `json:"principal,omitempty"`
	Checked   bool     `json:"checked"`
	Allowed   []string `json:"allowed,omitempty"`
	Denied    []string `json:"denied,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// OK reports whether the account is confirmed read-only.
func (r Result) OK() bool { return r.Checked && len(r.Allowed) == 0 }

// Check simulates the run's own identity against every mutating action.
//
// A missing iam:SimulatePrincipalPolicy permission downgrades the check to a
// note rather than blocking the run: a run that cannot prove itself read-only is
// still worth completing, and the coverage report says so.
func Check(ctx context.Context, cfg aws.Config, accountID string) Result {
	res := Result{AccountID: accountID}

	stsClient := sts.NewFromConfig(cfg)
	who, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		res.Note = "could not resolve caller identity: " + brief(err)
		return res
	}
	principal := aws.ToString(who.Arn)
	res.Principal = principal

	client := iam.NewFromConfig(cfg)
	out, err := client.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{
		PolicySourceArn: aws.String(iamPrincipalARN(principal)),
		ActionNames:     MutatingActions,
		ResourceArns:    []string{"*"},
	})
	if err != nil {
		res.Note = "iam:SimulatePrincipalPolicy unavailable: " + brief(err)
		return res
	}

	res.Checked = true
	for _, r := range out.EvaluationResults {
		action := aws.ToString(r.EvalActionName)
		if r.EvalDecision == "allowed" {
			res.Allowed = append(res.Allowed, action)
		}
		res.Denied = append(res.Denied, action)
	}
	return res
}

// iamPrincipalARN converts the caller's STS assumed-role ARN into the IAM role
// ARN that SimulatePrincipalPolicy requires as PolicySourceArn. Passing the
// session ARN makes IAM reject the call with InvalidInput. Session names
// cannot contain "/", so everything before the final segment is the role's
// path and name. Non-assumed-role ARNs (IAM users, federated users) are
// returned unchanged and left for IAM to accept or reject.
func iamPrincipalARN(callerARN string) string {
	parts := strings.SplitN(callerARN, ":", 6)
	if len(parts) != 6 || parts[2] != "sts" {
		return callerARN
	}
	rest, ok := strings.CutPrefix(parts[5], "assumed-role/")
	if !ok {
		return callerARN
	}
	i := strings.LastIndex(rest, "/")
	if i <= 0 {
		return callerARN
	}
	parts[2] = "iam"
	parts[5] = "role/" + rest[:i]
	return strings.Join(parts, ":")
}

// brief reduces an SDK error to a category, so nothing sensitive reaches output.
func brief(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return fmt.Sprintf("%T", err)
}
