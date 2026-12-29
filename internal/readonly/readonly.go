// Package readonly reports the results of scoped IAM policy simulations.
package readonly

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// MutatingActions is the set of Secrets Manager write actions that must be denied.
var MutatingActions = []string{
	"secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy",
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
func Check(ctx context.Context, cfg aws.Config, accountID, roleARN string) Result {
	res := Result{AccountID: accountID}

	stsClient := sts.NewFromConfig(cfg)
	who, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		res.Note = "could not resolve caller identity: " + brief(err)
		return res
	}
	principal := aws.ToString(who.Arn)
	res.Principal = principal

	if aws.ToString(who.Account) != accountID {
		res.Note = "caller account mismatch"
		return res
	}
	source := iamPrincipalARN(principal)
	if roleARN != "" {
		source = roleARN
	}
	return simulate(ctx, iam.NewFromConfig(cfg), source, res)
}

func simulate(ctx context.Context, client iam.SimulatePrincipalPolicyAPIClient, source string, res Result) Result {
	in := &iam.SimulatePrincipalPolicyInput{PolicySourceArn: aws.String(source), ActionNames: MutatingActions, ResourceArns: []string{"*"}}
	pending := map[string]bool{}
	for _, action := range MutatingActions {
		pending[action] = true
	}
	tokens := map[string]bool{}
	res.Note = "incomplete simulation"
	for {
		out, err := client.SimulatePrincipalPolicy(ctx, in)
		if err != nil {
			res.Note = "iam:SimulatePrincipalPolicy unavailable: " + brief(err)
			return res
		}
		for _, r := range out.EvaluationResults {
			action := aws.ToString(r.EvalActionName)
			if !pending[action] || len(r.MissingContextValues) > 0 {
				return res
			}
			delete(pending, action)
			switch r.EvalDecision {
			case "allowed":
				res.Allowed = append(res.Allowed, action)
			case "implicitDeny", "explicitDeny":
				res.Denied = append(res.Denied, action)
			default:
				return res
			}
		}
		if !out.IsTruncated {
			break
		}
		token := aws.ToString(out.Marker)
		if token == "" || tokens[token] {
			return res
		}
		tokens[token] = true
		in.Marker = out.Marker
	}
	if len(pending) == 0 {
		res.Checked = true
		res.Note = ""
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
	return fmt.Sprintf("%T", err)
}
