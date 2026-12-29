package readonly

import (
	"context"
	"encoding/json"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"os"
	"slices"
	"testing"
)

type simulator struct{ partial bool }

func (s simulator) SimulatePrincipalPolicy(_ context.Context, in *iam.SimulatePrincipalPolicyInput, _ ...func(*iam.Options)) (*iam.SimulatePrincipalPolicyOutput, error) {
	if in.Marker == nil {
		return &iam.SimulatePrincipalPolicyOutput{IsTruncated: !s.partial, Marker: aws.String("p2"), EvaluationResults: []types.EvaluationResult{{EvalActionName: &in.ActionNames[0], EvalDecision: "allowed"}}}, nil
	}
	out := &iam.SimulatePrincipalPolicyOutput{}
	for _, action := range in.ActionNames[1:] {
		out.EvaluationResults = append(out.EvaluationResults, types.EvaluationResult{EvalActionName: aws.String(action), EvalDecision: "explicitDeny"})
	}
	return out, nil
}
func TestPolicyParityAndDecisions(t *testing.T) {
	raw, err := os.ReadFile("../../policy/secrets-read-only.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Statement []struct {
			Effect string
			Action json.RawMessage
		}
	}
	if err = json.Unmarshal(raw, &policy); err != nil {
		t.Fatal(err)
	}
	var denied []string
	for _, s := range policy.Statement {
		if s.Effect == "Deny" {
			if err := json.Unmarshal(s.Action, &denied); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !slices.Equal(denied, MutatingActions) {
		t.Fatal("policy differs from simulation")
	}
	result := simulate(context.Background(), simulator{}, "role", Result{})
	if !result.Checked || result.OK() || len(result.Allowed) != 1 || !slices.Equal(result.Denied, denied[1:]) {
		t.Fatal(result)
	}
	if simulate(context.Background(), simulator{true}, "role", Result{}).Checked {
		t.Fatal("partial simulation accepted")
	}
}
