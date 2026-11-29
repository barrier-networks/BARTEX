package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Azure access for the Cloud Assessment page.
//
// This instance is a multi-tenant Entra application (scripts/azure-assessment-app.sh
// creates it). A customer grants it access in two steps: an administrator opens
// the admin-consent link, which creates the application's service principal in
// their tenant with read-only Microsoft Graph permissions, and then assigns that
// principal the Reader and Security Reader roles on the tenant root management
// group, which covers every subscription. Removing the enterprise application
// from the tenant removes all of it.
//
// The server authenticates as the application with its own secret, per customer
// tenant. It never holds a customer secret, and no Azure credential is handed to
// an agent: the assessment tools run on the server (azure_run.go) and agents
// read their output.
//
// It is off unless both variables are set:
//
//	BARTEX_AZURE_CLIENT_ID      the application (client) ID
//	BARTEX_AZURE_CLIENT_SECRET  a client secret of the application
//
// The secret is read once here and scrubbed from the environment (secretEnv).
const (
	azureLoginBase = "https://login.microsoftonline.com"
	azureARMBase   = "https://management.azure.com"
	azureGraphBase = "https://graph.microsoft.com"
	// The built-in roles the customer assigns. Both are read-only.
	azureReaderRole         = "Reader"
	azureSecurityReaderRole = "Security Reader"
	maxAzureSubscriptions   = 100
)

var azureGUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type azureAccess struct {
	clientID, secret              string
	http                          *http.Client
	loginBase, armBase, graphBase string
}

var azureAssessment = newAzureAccessFromEnv()

func newAzureAccessFromEnv() *azureAccess {
	return &azureAccess{
		clientID:  strings.TrimSpace(os.Getenv("BARTEX_AZURE_CLIENT_ID")),
		secret:    strings.TrimSpace(os.Getenv("BARTEX_AZURE_CLIENT_SECRET")),
		http:      &http.Client{Timeout: 30 * time.Second},
		loginBase: azureLoginBase, armBase: azureARMBase, graphBase: azureGraphBase,
	}
}

func (a *azureAccess) enabled() bool { return azureGUIDRe.MatchString(a.clientID) && a.secret != "" }

// consentURL is the admin-consent link for a customer tenant.
func (a *azureAccess) consentURL(tenant string) string {
	return a.loginBase + "/" + tenant + "/adminconsent?client_id=" + url.QueryEscape(a.clientID)
}

// token gets an application token for the customer tenant. resource is the API's
// base URL; the application's consented permissions on it decide what it allows.
func (a *azureAccess) token(ctx context.Context, tenant, resource string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", a.clientID)
	form.Set("client_secret", a.secret)
	form.Set("scope", resource+"/.default")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.loginBase+"/"+tenant+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken      string `json:"access_token"`
		ErrorDescription string `json:"error_description"`
	}
	status, err := a.do(req, &out)
	if err != nil {
		return "", err
	}
	if status != 200 || out.AccessToken == "" {
		// First line only: the rest is trace and correlation IDs.
		why, _, _ := strings.Cut(out.ErrorDescription, "\n")
		return "", fmt.Errorf("cannot sign in to tenant %s: %s", tenant, strings.TrimSpace(why))
	}
	return out.AccessToken, nil
}

func (a *azureAccess) do(req *http.Request, out any) (int, error) {
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, fmt.Errorf("unexpected answer (HTTP %d)", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

type azureAPIError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// get reads one JSON document with a bearer token.
func (a *azureAccess) get(ctx context.Context, token, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var raw json.RawMessage
	status, err := a.do(req, &raw)
	if err != nil {
		return err
	}
	if status != 200 {
		var apiErr azureAPIError
		_ = json.Unmarshal(raw, &apiErr)
		if apiErr.Error.Code != "" {
			return fmt.Errorf("%s (HTTP %d)", apiErr.Error.Code, status)
		}
		return fmt.Errorf("HTTP %d", status)
	}
	return json.Unmarshal(raw, out)
}

type azureSubscription struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

type azureTenantInfo struct {
	TenantID   string `json:"tenant_id"`
	TenantName string `json:"tenant_name,omitempty"`
	// PrincipalID is the object ID of this application's service principal in the
	// customer tenant: what the customer assigns the roles to.
	PrincipalID string `json:"principal_id,omitempty"`
	// GraphError says why the directory could not be read; empty when it can.
	GraphError    string              `json:"graph_error,omitempty"`
	Subscriptions []azureSubscription `json:"subscriptions"`
	// RoleCommands assign the two roles on the tenant root management group.
	RoleCommands []string `json:"role_commands,omitempty"`
}

// verify signs in to the customer tenant and reports what the application can
// see there: the directory through Microsoft Graph, and the subscriptions it has
// a role on through Azure Resource Manager. Signing in fails when consent has not
// been granted; a missing role shows as an empty subscription list.
func (a *azureAccess) verify(ctx context.Context, tenant string) (azureTenantInfo, error) {
	info := azureTenantInfo{TenantID: tenant, Subscriptions: []azureSubscription{}}
	arm, err := a.token(ctx, tenant, a.armBase)
	if err != nil {
		return info, err
	}
	if graph, err := a.token(ctx, tenant, a.graphBase); err != nil {
		info.GraphError = err.Error()
	} else {
		var sp struct {
			ID string `json:"id"`
		}
		if err := a.get(ctx, graph, a.graphBase+"/v1.0/servicePrincipals(appId='"+a.clientID+"')?$select=id", &sp); err != nil {
			info.GraphError = "cannot read the directory: " + err.Error()
		}
		info.PrincipalID = sp.ID
		var org struct {
			Value []struct {
				DisplayName string `json:"displayName"`
			} `json:"value"`
		}
		if err := a.get(ctx, graph, a.graphBase+"/v1.0/organization?$select=displayName", &org); err == nil && len(org.Value) > 0 {
			info.TenantName = org.Value[0].DisplayName
		}
	}
	next := a.armBase + "/subscriptions?api-version=2022-12-01"
	for next != "" && len(info.Subscriptions) < maxAzureSubscriptions {
		var page struct {
			Value []struct {
				SubscriptionID string `json:"subscriptionId"`
				DisplayName    string `json:"displayName"`
				State          string `json:"state"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := a.get(ctx, arm, next, &page); err != nil {
			return info, fmt.Errorf("cannot list subscriptions: %w", err)
		}
		for _, s := range page.Value {
			info.Subscriptions = append(info.Subscriptions, azureSubscription{ID: s.SubscriptionID, Name: s.DisplayName, State: s.State})
		}
		// Only follow a link back to the API it came from.
		next = ""
		if strings.HasPrefix(page.NextLink, a.armBase+"/") {
			next = page.NextLink
		}
	}
	if info.PrincipalID != "" {
		for _, role := range []string{azureReaderRole, azureSecurityReaderRole} {
			info.RoleCommands = append(info.RoleCommands, fmt.Sprintf(
				`az role assignment create --assignee-object-id %s --assignee-principal-type ServicePrincipal --role "%s" --scope /providers/Microsoft.Management/managementGroups/%s`,
				info.PrincipalID, role, tenant))
		}
	}
	return info, nil
}

// GET /api/cloud/azure/access?tenant=<id>
// Reports whether Azure access is configured; with a tenant ID it also returns
// that tenant's admin-consent link.
func (s *Server) azureAccessInfo(w http.ResponseWriter, r *http.Request) {
	a := azureAssessment
	if !a.enabled() {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	out := map[string]any{"enabled": true, "client_id": a.clientID}
	if tenant := strings.TrimSpace(r.URL.Query().Get("tenant")); tenant != "" {
		if !azureGUIDRe.MatchString(tenant) {
			writeErr(w, 400, "tenant must be a tenant ID (a GUID)")
			return
		}
		out["consent_url"] = a.consentURL(strings.ToLower(tenant))
	}
	writeJSON(w, 200, out)
}

// POST /api/cloud/azure/access/verify {"tenant_id": "..."}
func (s *Server) azureAccessVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	a := azureAssessment
	if !a.enabled() {
		writeErr(w, 400, "Azure access is not configured on this instance")
		return
	}
	tenant := strings.ToLower(strings.TrimSpace(req.TenantID))
	if !azureGUIDRe.MatchString(tenant) {
		writeErr(w, 400, "tenant_id must be a tenant ID (a GUID)")
		return
	}
	info, err := a.verify(r.Context(), tenant)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, info)
}

// checkRun confirms, before a task is created, that the application can sign in
// to the tenant and has a role on every subscription named.
func (a *azureAccess) checkRun(ctx context.Context, req azureRunReq) error {
	if !a.enabled() {
		return errors.New("Azure access is not configured on this instance")
	}
	info, err := a.verify(ctx, req.TenantID)
	if err != nil {
		return err
	}
	visible := map[string]bool{}
	for _, s := range info.Subscriptions {
		visible[strings.ToLower(s.ID)] = true
	}
	for _, id := range req.Subscriptions {
		if !visible[id] {
			return fmt.Errorf("this instance has no role on subscription %s in tenant %s", id, req.TenantID)
		}
	}
	return nil
}
