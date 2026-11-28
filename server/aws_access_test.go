package server

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

type fakeSTS struct {
	callerARN string
	assumeErr error
	// refuse makes AssumeRole fail for these external IDs only.
	refuse  map[string]bool
	assumed []*sts.AssumeRoleInput
}

func (f *fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Arn: aws.String(f.callerARN)}, nil
}

func (f *fakeSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.assumed = append(f.assumed, in)
	if f.assumeErr != nil {
		return nil, f.assumeErr
	}
	if f.refuse[aws.ToString(in.ExternalId)] {
		return nil, errors.New("AccessDenied")
	}
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("ASIA" + aws.ToString(in.RoleArn)[13:25]), SecretAccessKey: aws.String("secret"),
		SessionToken: aws.String("token"), Expiration: aws.Time(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)),
	}}, nil
}

func testAWSAccess(f *fakeSTS) *awsAccess {
	return &awsAccess{
		templateURL: "https://bucket.s3.amazonaws.com/aws-assessment-role.yaml",
		client:      f,
		extKey:      func() []byte { return []byte("instance-sub-key") },
	}
}

func TestAWSAccessDisabledWithoutConfig(t *testing.T) {
	t.Setenv("BARTEX_AWS_ACCESS_KEY_ID", "")
	a := newAWSAccessFromEnv()
	if a.enabled() {
		t.Fatal("role access must be off without the BARTEX_AWS_* variables")
	}
	if creds, err := a.taskCredentials(context.Background(), nil, ""); err != nil || creds != nil {
		t.Fatalf("no accounts: got %v, %v; want nothing and no error", creds, err)
	}
	if _, err := a.taskCredentials(context.Background(), []string{"111111111111"}, ""); err == nil {
		t.Fatal("accounts on an unconfigured instance must fail")
	}
}

func TestAWSAccessExternalIDPerAccount(t *testing.T) {
	a := testAWSAccess(&fakeSTS{})
	one, two := a.externalID("111111111111"), a.externalID("222222222222")
	if len(one) != 32 || one == two || one != a.externalID("111111111111") {
		t.Fatalf("external IDs must be 32 hex chars, stable and per account: %q %q", one, two)
	}
}

func TestAWSAccessLaunchURL(t *testing.T) {
	a := testAWSAccess(&fakeSTS{})
	principal := "arn:aws:iam::999999999999:user/bartex"
	raw := a.launchURL(principal, "111111111111", "eu-west-2")
	base, frag, _ := strings.Cut(raw, "#/stacks/quickcreate?")
	if base != "https://console.aws.amazon.com/cloudformation/home?region=eu-west-2" {
		t.Fatalf("base = %q", base)
	}
	q, err := url.ParseQuery(frag)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("templateURL") != a.templateURL || q.Get("param_TrustedPrincipalArn") != principal ||
		q.Get("param_ExternalId") != a.externalID("111111111111") || q.Get("stackName") != awsAssessmentStackName {
		t.Fatalf("query = %v", q)
	}
	if got := a.launchURL(principal, "111111111111", "not a region"); strings.Contains(got, "region=") {
		t.Fatalf("an invalid region must be dropped: %q", got)
	}
}

func TestAWSAccessPrincipalMustBeIAMUser(t *testing.T) {
	a := testAWSAccess(&fakeSTS{callerARN: "arn:aws:sts::999999999999:assumed-role/app/session"})
	if _, err := a.principalARN(context.Background()); err == nil {
		t.Fatal("an assumed-role identity must be rejected")
	}
	a = testAWSAccess(&fakeSTS{callerARN: "arn:aws:iam::999999999999:user/bartex"})
	if arn, err := a.principalARN(context.Background()); err != nil || arn != "arn:aws:iam::999999999999:user/bartex" {
		t.Fatalf("got %q, %v", arn, err)
	}
}

func TestAWSAccessTaskCredentials(t *testing.T) {
	f := &fakeSTS{}
	a := testAWSAccess(f)
	creds, err := a.taskCredentials(context.Background(), []string{"111111111111", " 222222222222 "}, "")
	if err != nil || len(creds) != 2 {
		t.Fatalf("got %d credentials, %v", len(creds), err)
	}
	in := f.assumed[1]
	if aws.ToString(in.RoleArn) != "arn:aws:iam::222222222222:role/BartexAssessment" ||
		aws.ToString(in.ExternalId) != a.externalID("222222222222") || aws.ToInt32(in.DurationSeconds) != 43200 {
		t.Fatalf("assume input = %+v", in)
	}
	c := creds[0]
	if c.Domain != "aws" || c.Username != "ASIA111111111111" || c.Password != "secret" ||
		!strings.Contains(c.Note, "accounts=111111111111") || !strings.Contains(c.Note, "aws_session_token=token") ||
		!strings.Contains(c.Note, "expires=2026-01-01T12:00:00Z") {
		t.Fatalf("credential = %+v", c)
	}

	for _, bad := range [][]string{{"12345"}, {"111111111111", "111111111111"}, make([]string, maxAWSRoleAccounts+1)} {
		if _, err := a.taskCredentials(context.Background(), bad, ""); err == nil {
			t.Errorf("accounts %v must be rejected", bad)
		}
	}

	f.assumeErr = errors.New("AccessDenied")
	if _, err := a.taskCredentials(context.Background(), []string{"111111111111"}, ""); err == nil ||
		!strings.Contains(err.Error(), "arn:aws:iam::111111111111:role/BartexAssessment") {
		t.Fatalf("a refused role must name the role: %v", err)
	}
}

func TestAWSAccessOrgExternalID(t *testing.T) {
	f := &fakeSTS{}
	a := testAWSAccess(f)
	const mgmt, member = "111111111111", "222222222222"
	org := a.orgExternalID(mgmt)
	if len(org) != 32 || org == a.externalID(mgmt) || org == a.orgExternalID(member) {
		t.Fatalf("the organization ID must differ from the account's own and per organization: %q", org)
	}

	// A member's role is tried with the organization's ID first.
	if _, err := a.taskCredentials(context.Background(), []string{member}, mgmt); err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(f.assumed[0].ExternalId); got != org || len(f.assumed) != 1 {
		t.Fatalf("member assumed with %q in %d calls, want the organization ID in one", got, len(f.assumed))
	}

	// A member that has its own stack falls back to its own ID.
	f.assumed, f.refuse = nil, map[string]bool{org: true}
	if _, err := a.taskCredentials(context.Background(), []string{member}, mgmt); err != nil {
		t.Fatal(err)
	}
	if len(f.assumed) != 2 || aws.ToString(f.assumed[1].ExternalId) != a.externalID(member) {
		t.Fatalf("no fallback to the account's own ID: %d calls", len(f.assumed))
	}

	// The management account itself only ever uses its own ID.
	f.assumed, f.refuse = nil, nil
	if _, err := a.taskCredentials(context.Background(), []string{mgmt}, mgmt); err != nil {
		t.Fatal(err)
	}
	if len(f.assumed) != 1 || aws.ToString(f.assumed[0].ExternalId) != a.externalID(mgmt) {
		t.Fatalf("management account assumed with the wrong ID")
	}

	if _, err := a.taskCredentials(context.Background(), []string{member}, "not-an-account"); err == nil {
		t.Fatal("an invalid management account must be rejected")
	}
}

func TestAWSAccessOrgLaunchURL(t *testing.T) {
	a := testAWSAccess(&fakeSTS{})
	principal := "arn:aws:iam::999999999999:user/bartex"
	raw := a.orgLaunchURL(principal, "111111111111", "r-ab12", "eu-west-2")
	_, frag, _ := strings.Cut(raw, "#/stacks/quickcreate?")
	q, err := url.ParseQuery(frag)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("templateURL") != "https://bucket.s3.amazonaws.com/aws-assessment-org.yaml" ||
		q.Get("param_RoleTemplateURL") != a.templateURL || q.Get("param_OrganizationalUnitIds") != "r-ab12" ||
		q.Get("param_ExternalId") != a.orgExternalID("111111111111") || q.Get("param_TrustedPrincipalArn") != principal {
		t.Fatalf("query = %v", q)
	}
}
