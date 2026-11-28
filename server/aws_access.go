package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/barrier-networks/bartex/db"
)

// One-click AWS access for the Cloud Assessment page.
//
// The customer creates a read-only role from a CloudFormation quick-create link
// (web/public/aws-assessment-role.yaml). The role trusts this instance's own IAM
// user and one external ID per customer account. At task creation the server
// assumes the role and stores the temporary keys as a task credential, so the
// agent gets the same scoped keys as with pasted ones and never assumes a role
// itself.
//
// It is off unless all three variables are set:
//
//	BARTEX_AWS_ACCESS_KEY_ID, BARTEX_AWS_SECRET_ACCESS_KEY
//	    keys of an IAM user whose only permission is sts:AssumeRole on
//	    arn:aws:iam::*:role/BartexAssessment. An IAM user, not a role: a role
//	    session can only chain into a one-hour session, too short for a run.
//	BARTEX_AWS_ASSESSMENT_TEMPLATE_URL
//	    https URL of the template in S3, which quick-create requires.
//
// The keys are read once here and scrubbed from the environment (secretEnv), so
// agent shells never hold this instance's own identity.
const (
	awsAssessmentRoleName  = "BartexAssessment"
	awsAssessmentStackName = "bartex-assessment"
	// Matches MaxSessionDuration in the template.
	awsAssessmentSession = 12 * time.Hour
	maxAWSRoleAccounts   = 10
)

var awsAccountIDRe = regexp.MustCompile(`^\d{12}$`)
var awsRegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)

type stsAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
	AssumeRole(context.Context, *sts.AssumeRoleInput, ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

type awsAccess struct {
	templateURL string
	client      stsAPI // nil = not configured
	extKey      func() []byte

	mu        sync.Mutex
	principal string // this instance's IAM user ARN, cached after the first lookup
}

var awsAssessment = newAWSAccessFromEnv()

func newAWSAccessFromEnv() *awsAccess {
	a := &awsAccess{extKey: db.AWSExternalIDKey}
	id := strings.TrimSpace(os.Getenv("BARTEX_AWS_ACCESS_KEY_ID"))
	secret := strings.TrimSpace(os.Getenv("BARTEX_AWS_SECRET_ACCESS_KEY"))
	a.templateURL = strings.TrimSpace(os.Getenv("BARTEX_AWS_ASSESSMENT_TEMPLATE_URL"))
	if id == "" || secret == "" || a.templateURL == "" {
		return a
	}
	a.client = sts.New(sts.Options{
		// STS is global; the regional endpoint only has to be one that every account has enabled.
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider(id, secret, ""),
	})
	return a
}

func (a *awsAccess) enabled() bool { return a.client != nil && len(a.extKey()) > 0 }

// externalID is stable per account for the life of the instance secret key, so
// a repeat assessment needs only the account ID.
func (a *awsAccess) externalID(account string) string {
	m := hmac.New(sha256.New, a.extKey())
	m.Write([]byte(account))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

func (a *awsAccess) roleARN(account string) string {
	return "arn:aws:iam::" + account + ":role/" + awsAssessmentRoleName
}

func (a *awsAccess) principalARN(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.principal != "" {
		return a.principal, nil
	}
	out, err := a.client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	arn := aws.ToString(out.Arn)
	if !strings.Contains(arn, ":user/") {
		return "", fmt.Errorf("BARTEX_AWS_ACCESS_KEY_ID belongs to %s; it must be an IAM user", arn)
	}
	a.principal = arn
	return arn, nil
}

// launchURL is the CloudFormation quick-create link that creates the role in the
// account the customer is signed in to.
func (a *awsAccess) launchURL(principal, account, region string) string {
	q := url.Values{}
	q.Set("templateURL", a.templateURL)
	q.Set("stackName", awsAssessmentStackName)
	q.Set("param_TrustedPrincipalArn", principal)
	q.Set("param_ExternalId", a.externalID(account))
	base := "https://console.aws.amazon.com/cloudformation/home"
	if awsRegionRe.MatchString(region) {
		base += "?region=" + region
	}
	return base + "#/stacks/quickcreate?" + q.Encode()
}

type awsSessionKeys struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Expires                                    time.Time
}

func (a *awsAccess) assume(ctx context.Context, account string, d time.Duration) (awsSessionKeys, error) {
	out, err := a.client.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(a.roleARN(account)),
		RoleSessionName: aws.String("bartex-assessment"),
		ExternalId:      aws.String(a.externalID(account)),
		DurationSeconds: aws.Int32(int32(d / time.Second)),
	})
	if err != nil {
		return awsSessionKeys{}, fmt.Errorf("cannot assume %s: %w", a.roleARN(account), err)
	}
	if out.Credentials == nil {
		return awsSessionKeys{}, errors.New("STS returned no credentials")
	}
	c := out.Credentials
	return awsSessionKeys{
		AccessKeyID: aws.ToString(c.AccessKeyId), SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken: aws.ToString(c.SessionToken), Expires: aws.ToTime(c.Expiration),
	}, nil
}

// taskCredentials assumes the assessment role in each account and returns one
// task credential per account, in the shape the Cloud Assessment page uses for
// pasted temporary keys.
func (a *awsAccess) taskCredentials(ctx context.Context, accounts []string) ([]taskCredentialReq, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	if !a.enabled() {
		return nil, errors.New("AWS role access is not configured on this instance")
	}
	if len(accounts) > maxAWSRoleAccounts {
		return nil, fmt.Errorf("at most %d AWS accounts per task", maxAWSRoleAccounts)
	}
	out := make([]taskCredentialReq, 0, len(accounts))
	seen := map[string]bool{}
	for _, raw := range accounts {
		account := strings.TrimSpace(raw)
		if !awsAccountIDRe.MatchString(account) || seen[account] {
			return nil, fmt.Errorf("invalid or duplicate AWS account ID %q", raw)
		}
		seen[account] = true
		k, err := a.assume(ctx, account, awsAssessmentSession)
		if err != nil {
			return nil, err
		}
		out = append(out, taskCredentialReq{
			Domain: "aws", Username: k.AccessKeyID, Password: k.SecretAccessKey,
			Note: fmt.Sprintf("AWS read-only, role %s; accounts=%s; expires=%s; aws_session_token=%s",
				a.roleARN(account), account, k.Expires.UTC().Format(time.RFC3339), k.SessionToken),
		})
	}
	return out, nil
}

// GET /api/cloud/aws/access?account=<id>&region=<region>
// Reports whether role access is configured; with an account ID it also returns
// that account's quick-create link.
func (s *Server) awsAccessInfo(w http.ResponseWriter, r *http.Request) {
	a := awsAssessment
	if !a.enabled() {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	principal, err := a.principalARN(r.Context())
	if err != nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "error": err.Error()})
		return
	}
	out := map[string]any{"enabled": true, "principal_arn": principal, "role_name": awsAssessmentRoleName}
	if account := strings.TrimSpace(r.URL.Query().Get("account")); account != "" {
		if !awsAccountIDRe.MatchString(account) {
			writeErr(w, 400, "account must be a 12-digit AWS account ID")
			return
		}
		out["launch_url"] = a.launchURL(principal, account, strings.TrimSpace(r.URL.Query().Get("region")))
	}
	writeJSON(w, 200, out)
}

// POST /api/cloud/aws/access/verify {"account_id": "..."}
// Assumes the role for the shortest session STS allows and discards the keys.
func (s *Server) awsAccessVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccountID string `json:"account_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	a := awsAssessment
	if !a.enabled() {
		writeErr(w, 400, "AWS role access is not configured on this instance")
		return
	}
	account := strings.TrimSpace(req.AccountID)
	if !awsAccountIDRe.MatchString(account) {
		writeErr(w, 400, "account_id must be a 12-digit AWS account ID")
		return
	}
	if _, err := a.assume(r.Context(), account, 15*time.Minute); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "role_arn": a.roleARN(account)})
}
