// Copyright 2019 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package saw

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/api/bigquery/v2" /* copybara-comment: bigquery */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/globalflags" /* copybara-comment: globalflags */

	glog "github.com/golang/glog" /* copybara-comment */
)

const (
	bqDataOwnerRole  = "roles/bigquery.dataOwner"
	bqDataEditorRole = "roles/bigquery.dataEditor"
	bqDataViewerRole = "roles/bigquery.dataViewer"

	// bqExpiredGrantRetention is how long an expired grant stays in a dataset
	// access list before a later update removes it. The margin keeps a clock
	// difference between this server and IAM from removing a grant that is still
	// valid.
	bqExpiredGrantRetention = time.Hour
)

// backingAccountIDRE matches the account IDs that HashExternalID generates.
var backingAccountIDRE = regexp.MustCompile(`^i[0-9a-f]{29}$`)

// BQPolicyClient is used to manage IAM policy on BQ Datasets.
type BQPolicyClient struct {
	bqdsc *bigquery.DatasetsService
}

// Get fetches the BigQuery dataset with IAM v3 access policy conditions enabled.
func (c *BQPolicyClient) Get(ctx context.Context, project string, dataset string) (*bigquery.Dataset, error) {
	return c.bqdsc.Get(project, dataset).AccessPolicyVersion(iamVersion).Context(ctx).Do()
}

// Set patches the BigQuery dataset access list using IAM v3 access policy
// conditions. The patch fails if the dataset changed after ds was read.
func (c *BQPolicyClient) Set(ctx context.Context, project string, dataset string, ds *bigquery.Dataset) error {
	call := c.bqdsc.Patch(project, dataset, &bigquery.Dataset{Access: ds.Access, Etag: ds.Etag}).AccessPolicyVersion(iamVersion).Context(ctx)
	if ds.Etag != "" {
		// A patch replaces the whole access list, so a patch built from a stale
		// read would drop the entries that another request added in between.
		call.Header().Set("If-Match", ds.Etag)
	}
	_, err := call.Do()
	return err
}

func applyBQDSChange(ctx context.Context, bqdsc BQPolicy, email string, project string, dataset string, roles []string, ttl time.Duration, state *backoffState) error {
	ds, err := bqdsc.Get(ctx, project, dataset)
	if err != nil {
		return convertToPermanentErrorIfApplicable(err, fmt.Errorf("getting BigQuery dataset %q of project %q: %v", dataset, project, err))
	}
	if len(state.failedEtag) > 0 && state.failedEtag == ds.Etag {
		return convertToPermanentErrorIfApplicable(state.prevErr, fmt.Errorf("updating BigQuery dataset %q of project %q: %v", dataset, project, state.prevErr))
	}

	for _, role := range roles {
		bqdsAddPolicy(ds, role, email, ttl)
	}

	// Only patch the updated access list.
	if err := bqdsc.Set(ctx, project, dataset, ds); err != nil {
		state.failedEtag = ds.Etag
		state.prevErr = err
		glog.Errorf("set iam for bq failed: etag=%s err=%v", ds.Etag, err)
		return err
	}
	return nil
}

// bqdsAddPolicy grants role on ds to the backing account email.
func bqdsAddPolicy(ds *bigquery.Dataset, role, email string, ttl time.Duration) {
	if globalflags.DisableIAMConditionExpiry {
		bqdsAddPolicyWithConditionExpDisabled(ds, role, email)
		return
	}
	bqdsAddPolicyWithConditionExpEnabled(ds, role, email, ttl)
}

// bqdsAddPolicyWithConditionExpEnabled grants role on ds to email until ttl
// from now. It reuses an entry that already grants the role to email when that
// entry has no condition or only an expiry, and leaves entries with any other
// condition as they are. It also removes grants to backing accounts that
// expired more than bqExpiredGrantRetention ago, so that the access list does
// not grow without bound.
func bqdsAddPolicyWithConditionExpEnabled(ds *bigquery.Dataset, role, email string, ttl time.Duration) {
	normalizedRole := normalizeBQRole(role)
	if normalizedRole == bqDataOwnerRole && onlyUnconditionalOwner(ds.Access, email) {
		// BigQuery rejects a dataset whose owner entries all have a condition, so
		// this grant has to stay without an expiry.
		return
	}

	now := timeNow()
	exp := now.Add(ttl)

	var (
		access   []*bigquery.DatasetAccess
		existing *bigquery.DatasetAccess
	)
	for _, a := range ds.Access {
		if !bqAccessMatches(a, normalizedRole, email) {
			if !isStaleBackingAccountGrant(a, email, now) {
				access = append(access, a)
			}
			continue
		}
		if a.Condition != nil {
			prevExp := expiryInCondition(a.Condition.Expression)
			if prevExp.IsZero() {
				// The condition is not an expiry, so someone else manages this entry.
				access = append(access, a)
				continue
			}
			if prevExp.After(exp) {
				// Do not shorten a grant that expires after this request.
				exp = prevExp
			}
		}
		if existing == nil {
			existing = a
			access = append(access, a)
		}
	}

	cond := &bigquery.Expr{
		Title:      "Expiry",
		Expression: toExpiryConditionExpr(exp),
	}
	if existing == nil {
		access = append(access, &bigquery.DatasetAccess{
			UserByEmail: email,
			Role:        role,
			Condition:   cond,
		})
	} else if existing.Condition == nil || !expiryInCondition(existing.Condition.Expression).Equal(exp) {
		existing.Condition = cond
	}
	ds.Access = access
}

func bqdsAddPolicyWithConditionExpDisabled(ds *bigquery.Dataset, role, email string) {
	normalizedRole := normalizeBQRole(role)
	for _, a := range ds.Access {
		if bqAccessMatches(a, normalizedRole, email) && a.Condition == nil {
			return
		}
	}
	ds.Access = append(ds.Access, &bigquery.DatasetAccess{
		UserByEmail: email,
		Role:        role,
	})
}

// normalizeBQRole maps BigQuery legacy dataset role names returned by datasets.get
// to their canonical IAM role names so existing entries match new grants.
func normalizeBQRole(role string) string {
	switch strings.ToUpper(role) {
	case "OWNER":
		return bqDataOwnerRole
	case "WRITER":
		return bqDataEditorRole
	case "READER":
		return bqDataViewerRole
	default:
		return role
	}
}

func bqAccessMatches(a *bigquery.DatasetAccess, normalizedRole, email string) bool {
	if a == nil || email == "" || normalizeBQRole(a.Role) != normalizedRole {
		return false
	}
	return strings.EqualFold(a.UserByEmail, email) || strings.EqualFold(a.IamMember, "serviceAccount:"+email)
}

// onlyUnconditionalOwner reports whether email has an owner entry without a
// condition in access and no other principal has one.
func onlyUnconditionalOwner(access []*bigquery.DatasetAccess, email string) bool {
	found := false
	for _, a := range access {
		if a == nil || a.Condition != nil || normalizeBQRole(a.Role) != bqDataOwnerRole {
			continue
		}
		if !bqAccessMatches(a, bqDataOwnerRole, email) {
			return false
		}
		found = true
	}
	return found
}

// isStaleBackingAccountGrant reports whether a grants a role to a backing
// account in the project of email under an expiry condition that ran out more
// than bqExpiredGrantRetention ago. Such an entry gives no access any more.
func isStaleBackingAccountGrant(a *bigquery.DatasetAccess, email string, now time.Time) bool {
	if a == nil || a.Condition == nil {
		return false
	}
	exp := expiryInCondition(a.Condition.Expression)
	if exp.IsZero() || !exp.Add(bqExpiredGrantRetention).Before(now) {
		return false
	}
	id, domain, ok := strings.Cut(a.UserByEmail, "@")
	if !ok || !backingAccountIDRE.MatchString(id) {
		return false
	}
	_, wantDomain, ok := strings.Cut(email, "@")
	return ok && strings.EqualFold(domain, wantDomain)
}
