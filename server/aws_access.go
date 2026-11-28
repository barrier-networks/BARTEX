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
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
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
// Whole organization: a second template (web/public/aws-assessment-org.yaml),
// launched in the management account, is a StackSet that puts the same role in
// every member account. A StackSet passes one set of parameters to every
// account, so those roles share an external ID derived from the management
// account's ID. The server lists the member accounts through the management
// account's own role and assumes each member's role directly; no role is ever
// assumed from inside a customer account.
//
// It is off unless all three variables are set:
//
//	BARTEX_AWS_ACCESS_KEY_ID, BARTEX_AWS_SECRET_ACCESS_KEY
//	    keys of an IAM user whose only permission is sts:AssumeRole on
//	    arn:aws:iam::*:role/BartexAssessment. An IAM user, not a role: a role
//	    session can only chain into a one-hour session, too short for a run.
//	BARTEX_AWS_ASSESSMENT_TEMPLATE_URL
//	    https URL of the template in S3, which quick-create requires. The
//	    organization template is expected beside it, as aws-assessment-org.yaml.
//
// The keys are read once here and scrubbed from the environment (secretEnv), so
// agent shells never hold this instance's own identity.
const (
	awsAssessmentRoleName  = "BartexAssessment"
	awsAssessmentStackName = "bartex-assessment"
	// Matches MaxSessionDuration in the template.
	awsAssessmentSession = 12 * time.Hour
	maxAWSRoleAccounts   = 50
	awsOrgTemplateName   = "aws-assessment-org.yaml"
	awsOrgStackName      = "bartex-assessment-org"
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
	// listOrg lists an organization's active accounts and its root ID with the
	// management account's session keys.
	listOrg func(ctx context.Context, k awsSessionKeys) ([]awsOrgAccount, string, error)

	mu        sync.Mutex
	principal string // this instance's IAM user ARN, cached after the first lookup
}

var awsAssessment = newAWSAccessFromEnv()

func newAWSAccessFromEnv() *awsAccess {
	a := &awsAccess{extKey: db.AWSExternalIDKey, listOrg: listAWSOrg}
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

// orgExternalID is shared by every member role a management account's StackSet
// creates. The "org:" prefix keeps it apart from that account's own ID.
func (a *awsAccess) orgExternalID(management string) string {
	return a.externalID("org:" + management)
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

// assume takes the assessment role in account. management is the organization's
// management account when the role may have come from its StackSet, else "": a
// member's role is then tried with the organization's external ID first and
// with the account's own second, so a member that has its own stack still works.
func (a *awsAccess) assume(ctx context.Context, account, management string, d time.Duration) (awsSessionKeys, error) {
	ids := []string{a.externalID(account)}
	if management != "" && management != account {
		ids = []string{a.orgExternalID(management), a.externalID(account)}
	}
	var out *sts.AssumeRoleOutput
	var err error
	for _, id := range ids {
		out, err = a.client.AssumeRole(ctx, &sts.AssumeRoleInput{
			RoleArn:         aws.String(a.roleARN(account)),
			RoleSessionName: aws.String("bartex-assessment"),
			ExternalId:      aws.String(id),
			DurationSeconds: aws.Int32(int32(d / time.Second)),
		})
		if err == nil {
			break
		}
	}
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
func (a *awsAccess) taskCredentials(ctx context.Context, accounts []string, management string) ([]taskCredentialReq, error) {
	if len(accounts) == 0 {
		return nil, nil
	}
	if !a.enabled() {
		return nil, errors.New("AWS role access is not configured on this instance")
	}
	if len(accounts) > maxAWSRoleAccounts {
		return nil, fmt.Errorf("at most %d AWS accounts per task", maxAWSRoleAccounts)
	}
	management = strings.TrimSpace(management)
	if management != "" && !awsAccountIDRe.MatchString(management) {
		return nil, fmt.Errorf("invalid management account ID %q", management)
	}
	out := make([]taskCredentialReq, 0, len(accounts))
	seen := map[string]bool{}
	for _, raw := range accounts {
		account := strings.TrimSpace(raw)
		if !awsAccountIDRe.MatchString(account) || seen[account] {
			return nil, fmt.Errorf("invalid or duplicate AWS account ID %q", raw)
		}
		seen[account] = true
		k, err := a.assume(ctx, account, management, awsAssessmentSession)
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

type awsOrgAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func listAWSOrg(ctx context.Context, k awsSessionKeys) ([]awsOrgAccount, string, error) {
	client := organizations.New(organizations.Options{
		Region:      "us-east-1", // Organizations is a global service served from here
		Credentials: credentials.NewStaticCredentialsProvider(k.AccessKeyID, k.SecretAccessKey, k.SessionToken),
	})
	var accounts []awsOrgAccount
	pages := organizations.NewListAccountsPaginator(client, &organizations.ListAccountsInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, "", err
		}
		for _, acct := range page.Accounts {
			if acct.Status == orgtypes.AccountStatusActive {
				accounts = append(accounts, awsOrgAccount{ID: aws.ToString(acct.Id), Name: aws.ToString(acct.Name)})
			}
		}
	}
	roots, err := client.ListRoots(ctx, &organizations.ListRootsInput{})
	if err != nil {
		return nil, "", err
	}
	if len(roots.Roots) == 0 {
		return nil, "", errors.New("the organization has no root")
	}
	return accounts, aws.ToString(roots.Roots[0].Id), nil
}

// orgLaunchURL is the quick-create link for the StackSet. It targets the
// organization root, so every member account gets the role; the operator can
// narrow it to OUs on the console page before creating the stack.
func (a *awsAccess) orgLaunchURL(principal, management, rootID, region string) string {
	q := url.Values{}
	q.Set("templateURL", a.templateURL[:strings.LastIndex(a.templateURL, "/")+1]+awsOrgTemplateName)
	q.Set("stackName", awsOrgStackName)
	q.Set("param_TrustedPrincipalArn", principal)
	q.Set("param_ExternalId", a.orgExternalID(management))
	q.Set("param_OrganizationalUnitIds", rootID)
	q.Set("param_RoleTemplateURL", a.templateURL)
	base := "https://console.aws.amazon.com/cloudformation/home"
	if awsRegionRe.MatchString(region) {
		base += "?region=" + region
	}
	return base + "#/stacks/quickcreate?" + q.Encode()
}

// POST /api/cloud/aws/org {"management_account": "...", "region": "..."}
// Lists the organization's active accounts through the management account's
// role, and returns the StackSet's quick-create link.
func (s *Server) awsOrgInfo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ManagementAccount string `json:"management_account"`
		Region            string `json:"region"`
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
	management := strings.TrimSpace(req.ManagementAccount)
	if !awsAccountIDRe.MatchString(management) {
		writeErr(w, 400, "management_account must be a 12-digit AWS account ID")
		return
	}
	principal, err := a.principalARN(r.Context())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	k, err := a.assume(r.Context(), management, "", 15*time.Minute)
	if err != nil {
		writeErr(w, 400, err.Error()+" (create the role in the management account first)")
		return
	}
	accounts, rootID, err := a.listOrg(r.Context(), k)
	if err != nil {
		writeErr(w, 400, "cannot list the organization from "+management+": "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"management_account": management,
		"accounts":           accounts,
		"root_id":            rootID,
		"launch_url":         a.orgLaunchURL(principal, management, rootID, strings.TrimSpace(req.Region)),
	})
}

// POST /api/cloud/aws/access/verify {"account_id": "...", "management_account": "..."}
// Assumes the role for the shortest session STS allows and discards the keys.
func (s *Server) awsAccessVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccountID         string `json:"account_id"`
		ManagementAccount string `json:"management_account"`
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
	management := strings.TrimSpace(req.ManagementAccount)
	if !awsAccountIDRe.MatchString(account) || (management != "" && !awsAccountIDRe.MatchString(management)) {
		writeErr(w, 400, "account_id and management_account must be 12-digit AWS account IDs")
		return
	}
	if _, err := a.assume(r.Context(), account, management, 15*time.Minute); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "role_arn": a.roleARN(account)})
}
