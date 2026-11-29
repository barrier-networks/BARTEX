package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The tools an AWS run adds to Pacu (pacu_run.go), one step per account, each
// with the account's read-only keys through the profile the run writes. Which
// of them run follows the areas the request names:
//
//	identity    access-analyzer  the account's own IAM Access Analyzer findings:
//	                             what AWS has worked out is shared outside it
//	resources   cloudfox         CloudFox all-checks: reachable endpoints, role
//	                             trusts, secrets left in configuration
//	kubernetes  kubernetes       Prowler's Kubernetes checks inside each EKS cluster
//	posture     prowler          Prowler's AWS posture checks
//
// Every one only reads. Prowler goes last because it takes longest.

const (
	cloudFoxTimeout = 2 * time.Hour
	awsCLITimeout   = 10 * time.Minute
	eksCheckTimeout = 30 * time.Minute
)

var (
	execCloudFox = execTool("cloudfox", cloudFoxTimeout)
	// Variables so tests can stand in for the binaries.
	awsCLI        = execTool("aws", awsCLITimeout)
	prowlerForEKS = execTool("prowler", eksCheckTimeout)
)

// neededStep is a step and the binary that must be installed for it to run.
type neededStep struct {
	awsStep
	needs string
}

func awsSteps(req pacuRunReq) []neededStep {
	withRegions := func(dir string) func(string, []string) []string {
		return func(out string, regions []string) []string {
			return append([]string{filepath.Join(out, dir)}, regions...)
		}
	}
	var steps []neededStep
	if req.has(checkIdentity) {
		steps = append(steps, neededStep{awsStep{name: "access-analyzer", tool: execAccessAnalyzer, args: withRegions("access-analyzer")}, "aws"})
	}
	if req.has(checkResources) {
		steps = append(steps, neededStep{awsStep{name: "cloudfox", tool: execCloudFox, args: func(out string, _ []string) []string {
			return cloudFoxAWSArgs(filepath.Join(out, "cloudfox"))
		}}, "cloudfox"})
	}
	if req.has(checkKubernetes) {
		steps = append(steps, neededStep{awsStep{name: "kubernetes", tool: execEKSChecks, args: withRegions("kubernetes")}, "prowler"})
	}
	if req.has(checkPosture) {
		steps = append(steps, neededStep{awsStep{name: "prowler", tool: execProwler, args: func(out string, regions []string) []string {
			return prowlerAWSArgs(regions, filepath.Join(out, "prowler"))
		}}, "prowler"})
	}
	return steps
}

// cloudFoxAWSArgs runs every CloudFox AWS command with its defaults. CloudFox
// has no region option: it reads every region enabled in the account. -y stops
// it asking anything, and -v 1 keeps the tables out of the step's log, since
// they are written to the output directory anyway.
func cloudFoxAWSArgs(dir string) []string {
	return []string{"aws", "--profile", pacuProfile, "--outdir", dir, "-y", "-v", "1", "all-checks"}
}

var awsNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func awsJSON(ctx context.Context, env []string, into any, args ...string) (string, error) {
	out, err := awsCLI(ctx, env, append(args, "--profile", pacuProfile, "--output", "json")...)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(out), into); err != nil {
		return out, errors.New("unexpected output from the AWS CLI")
	}
	return out, nil
}

// lastLine is the part of a CLI error worth putting in a log.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// execAccessAnalyzer saves the active findings of every IAM Access Analyzer the
// account has in the regions given. args is the output directory, then the
// regions. It creates no analyzer: an account without one gets a note saying so.
func execAccessAnalyzer(ctx context.Context, env []string, args ...string) (string, error) {
	dir, regions := args[0], args[1:]
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	var log strings.Builder
	active, unreadable := 0, 0
	for _, region := range regions {
		var list struct {
			Analyzers []struct{ Arn, Name, Type, Status string } `json:"analyzers"`
		}
		if out, err := awsJSON(ctx, env, &list, "accessanalyzer", "list-analyzers", "--region", region); err != nil {
			unreadable++
			fmt.Fprintf(&log, "%s: could not list analyzers: %s\n", region, lastLine(out))
			continue
		}
		for _, a := range list.Analyzers {
			if a.Status != "ACTIVE" || !awsNameRe.MatchString(a.Name) {
				fmt.Fprintf(&log, "%s: analyzer %s (%s) is %s; skipped\n", region, a.Name, a.Type, a.Status)
				continue
			}
			var found struct {
				Findings []json.RawMessage `json:"findings"`
			}
			out, err := awsJSON(ctx, env, &found, "accessanalyzer", "list-findings-v2", "--analyzer-arn", a.Arn,
				"--filter", `{"status":{"eq":["ACTIVE"]}}`, "--region", region)
			if err != nil {
				unreadable++
				fmt.Fprintf(&log, "%s: could not read the findings of %s: %s\n", region, a.Name, lastLine(out))
				continue
			}
			active++
			file := filepath.Join(dir, region+"-"+a.Name+".json")
			if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
				return log.String(), err
			}
			fmt.Fprintf(&log, "%s: analyzer %s (%s): %d active finding(s), saved to %s\n", region, a.Name, a.Type, len(found.Findings), file)
		}
	}
	if active == 0 && unreadable == 0 {
		log.WriteString("No active IAM Access Analyzer in the regions assessed. Without one, AWS is not reporting which resources are shared outside the account.\n")
	}
	if unreadable > 0 && active == 0 {
		return log.String(), errors.New("IAM Access Analyzer could not be read")
	}
	return log.String(), nil
}

// execEKSChecks runs Prowler's Kubernetes checks inside every EKS cluster of the
// account in the regions given. args is the output directory, then the regions.
// The assessment role can only read a cluster that grants it an access entry
// and whose API endpoint this instance can reach; a cluster it cannot read is
// reported as a failed step that says what to grant.
func execEKSChecks(ctx context.Context, env []string, args ...string) (string, error) {
	dir, regions := args[0], args[1:]
	home := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "HOME="); ok {
			home = v
		}
	}
	if home == "" {
		return "", errors.New("no home directory for the kubeconfig")
	}
	var log strings.Builder
	clusters, failed := 0, 0
	for _, region := range regions {
		var list struct {
			Clusters []string `json:"clusters"`
		}
		if out, err := awsJSON(ctx, env, &list, "eks", "list-clusters", "--region", region); err != nil {
			failed++
			fmt.Fprintf(&log, "%s: could not list clusters: %s\n", region, lastLine(out))
			continue
		}
		for _, name := range list.Clusters {
			if !awsNameRe.MatchString(name) {
				continue
			}
			clusters++
			id := region + "-" + name
			// With the keys' profile named in it, so it stays in the run's home.
			kubeconfig := filepath.Join(home, "kube", id)
			if out, err := awsCLI(ctx, env, "eks", "update-kubeconfig", "--name", name, "--region", region,
				"--profile", pacuProfile, "--kubeconfig", kubeconfig); err != nil {
				failed++
				fmt.Fprintf(&log, "%s: could not get access details: %s\n", id, lastLine(out))
				continue
			}
			out, err := prowlerForEKS(ctx, env, append([]string{"kubernetes", "--kubeconfig-file", kubeconfig},
				prowlerOutputArgs(filepath.Join(dir, id))...)...)
			fmt.Fprintf(&log, "== %s\n%s\n", id, out)
			if err == nil {
				for _, refused := range []string{"Unauthorized", "Forbidden", "Max retries exceeded", "timed out"} {
					if strings.Contains(out, refused) {
						err = errors.New("the cluster refused or could not be reached")
						break
					}
				}
			}
			if err != nil {
				failed++
				fmt.Fprintf(&log, "%s: not assessed: %v. Give the assessment role a read-only access entry on the cluster (AmazonEKSViewPolicy), and check its API endpoint is reachable from this instance.\n", id, err)
			}
		}
	}
	if clusters == 0 && failed == 0 {
		log.WriteString("No EKS clusters in the regions assessed.\n")
	}
	if failed > 0 {
		return log.String(), fmt.Errorf("%d cluster or region check(s) could not be completed", failed)
	}
	return log.String(), nil
}
