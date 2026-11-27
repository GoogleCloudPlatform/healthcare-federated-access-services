// Copyright 2020 Google LLC.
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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp" /* copybara-comment */
	"google.golang.org/api/bigquery/v2" /* copybara-comment: bigquery */
	"google.golang.org/api/googleapi" /* copybara-comment: googleapi */
	"google.golang.org/api/option" /* copybara-comment: option */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/globalflags" /* copybara-comment: globalflags */
)

// bqExpiry returns the condition that bqdsAddPolicy writes for a grant that
// ends at the given time.
func bqExpiry(at time.Time) *bigquery.Expr {
	return &bigquery.Expr{Title: "Expiry", Expression: toExpiryConditionExpr(at)}
}

// newBQPolicyClient returns a BQPolicyClient that sends its requests to url.
func newBQPolicyClient(t *testing.T, url string) *BQPolicyClient {
	t.Helper()
	svc, err := bigquery.NewService(context.Background(), option.WithEndpoint(url), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("bigquery.NewService() failed: %v", err)
	}
	return &BQPolicyClient{bqdsc: bigquery.NewDatasetsService(svc)}
}

func TestBQDSAddPolicy_DisableIAMConditionExpiry(t *testing.T) {
	globalflags.DisableIAMConditionExpiry = true
	timeNow = fakeTime
	t.Cleanup(func() {
		globalflags.DisableIAMConditionExpiry = false
		timeNow = time.Now
	})

	ttl := time.Hour
	const email = "sa@example.iam.gserviceaccount.com"
	expiry := bqExpiry(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	tests := []struct {
		name string
		ds   *bigquery.Dataset
		role string
		want *bigquery.Dataset
	}{
		{
			name: "insert_new_entry",
			ds:   &bigquery.Dataset{},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "roles/bigquery.dataViewer", UserByEmail: email},
				},
			},
		},
		{
			name: "deduplicate_same_role",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "roles/bigquery.dataViewer", UserByEmail: email},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "roles/bigquery.dataViewer", UserByEmail: email},
				},
			},
		},
		{
			name: "deduplicate_legacy_role",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email},
				},
			},
		},
		{
			name: "add_entry_next_to_expiring_entry",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: expiry},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: expiry},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bqdsAddPolicy(tc.ds, tc.role, email, ttl)
			if diff := cmp.Diff(tc.want, tc.ds); diff != "" {
				t.Errorf("bqdsAddPolicy(%q, %q, %v) diff (-want +got):\n%s", tc.role, email, ttl, diff)
			}
		})
	}
}

func TestBQDSAddPolicy_EnableIAMConditionExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	ttl := time.Hour
	newExp := now.Add(ttl)
	longerExp := now.Add(24 * time.Hour)
	const (
		email = "sa@example.iam.gserviceaccount.com"
		// HashExternalID gives the IDs of backing accounts this form.
		backingAccount = "i0123456789abcdef0123456789abc@example.iam.gserviceaccount.com"
	)
	tablesOnly := &bigquery.Expr{
		Title:      "Public tables",
		Expression: `resource.name.startsWith("projects/data-proj/datasets/ds-1/tables/public_")`,
	}

	tests := []struct {
		name string
		ds   *bigquery.Dataset
		role string
		want *bigquery.Dataset
	}{
		{
			name: "insert_new_entry",
			ds:   &bigquery.Dataset{},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "preserve_other_entries",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", SpecialGroup: "projectOwners"},
					{Role: "READER", UserByEmail: "other@example.iam.gserviceaccount.com"},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", SpecialGroup: "projectOwners"},
					{Role: "READER", UserByEmail: "other@example.iam.gserviceaccount.com"},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "update_expired_legacy_role",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(now.Add(-time.Minute))},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "keep_longer_expiry_legacy_role",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(longerExp)},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(longerExp)},
				},
			},
		},
		{
			name: "upgrade_unconditional_entry",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "deduplicate_existing_entries",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(longerExp)},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: bqExpiry(longerExp)},
				},
			},
		},
		{
			name: "match_iam_member_entry",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "WRITER", IamMember: "serviceAccount:" + email},
				},
			},
			role: "roles/bigquery.dataEditor",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "WRITER", IamMember: "serviceAccount:" + email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "separate_roles_for_same_user",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "WRITER", UserByEmail: email, Condition: bqExpiry(now.Add(-time.Hour))},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "WRITER", UserByEmail: email, Condition: bqExpiry(now.Add(-time.Hour))},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "keep_entry_with_other_condition",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: tablesOnly},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "READER", UserByEmail: email, Condition: tablesOnly},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "keep_only_unconditional_owner",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", UserByEmail: email},
					{Role: "OWNER", UserByEmail: "other@example.iam.gserviceaccount.com", Condition: bqExpiry(longerExp)},
				},
			},
			role: "roles/bigquery.dataOwner",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", UserByEmail: email},
					{Role: "OWNER", UserByEmail: "other@example.iam.gserviceaccount.com", Condition: bqExpiry(longerExp)},
				},
			},
		},
		{
			name: "expire_owner_next_to_another_owner",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", SpecialGroup: "projectOwners"},
					{Role: "OWNER", UserByEmail: email},
				},
			},
			role: "roles/bigquery.dataOwner",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", SpecialGroup: "projectOwners"},
					{Role: "OWNER", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
		{
			name: "remove_stale_backing_account_grants",
			ds: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					// Expired more than bqExpiredGrantRetention ago.
					{Role: "READER", UserByEmail: backingAccount, Condition: bqExpiry(now.Add(-2 * time.Hour))},
					// Expired less than bqExpiredGrantRetention ago.
					{Role: "WRITER", UserByEmail: backingAccount, Condition: bqExpiry(now.Add(-30 * time.Minute))},
					// No expiry.
					{Role: "OWNER", UserByEmail: backingAccount},
					// A service account of the same project that is not a backing account.
					{Role: "READER", UserByEmail: "etl-job@example.iam.gserviceaccount.com", Condition: bqExpiry(now.Add(-2 * time.Hour))},
					// A backing account of another project.
					{Role: "READER", UserByEmail: "i0123456789abcdef0123456789abc@other.iam.gserviceaccount.com", Condition: bqExpiry(now.Add(-2 * time.Hour))},
				},
			},
			role: "roles/bigquery.dataViewer",
			want: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{
					{Role: "WRITER", UserByEmail: backingAccount, Condition: bqExpiry(now.Add(-30 * time.Minute))},
					{Role: "OWNER", UserByEmail: backingAccount},
					{Role: "READER", UserByEmail: "etl-job@example.iam.gserviceaccount.com", Condition: bqExpiry(now.Add(-2 * time.Hour))},
					{Role: "READER", UserByEmail: "i0123456789abcdef0123456789abc@other.iam.gserviceaccount.com", Condition: bqExpiry(now.Add(-2 * time.Hour))},
					{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(newExp)},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bqdsAddPolicy(tc.ds, tc.role, email, ttl)
			if diff := cmp.Diff(tc.want, tc.ds); diff != "" {
				t.Errorf("bqdsAddPolicy(%q, %q, %v) diff (-want +got):\n%s", tc.role, email, ttl, diff)
			}
		})
	}
}

func TestApplyBQDSChange_GrantsEachRoleOnce(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	const (
		email = "sa@example.iam.gserviceaccount.com"
		ttl   = time.Hour
	)
	roles := []string{"roles/bigquery.dataViewer", "roles/bigquery.dataEditor", "roles/bigquery.dataViewer"}
	bq := &statefulBQ{datasets: make(map[string]*bigquery.Dataset)}

	// The second call reads the roles of the first call back under their legacy
	// names.
	for i := 0; i < 2; i++ {
		if err := applyBQDSChange(context.Background(), bq, email, "data-proj", "ds-1", roles, ttl, &backoffState{}); err != nil {
			t.Fatalf("applyBQDSChange(%q, %v) failed: %v", email, roles, err)
		}
	}

	want := []*bigquery.DatasetAccess{
		{Role: "READER", UserByEmail: email, Condition: bqExpiry(now.Add(ttl))},
		{Role: "WRITER", UserByEmail: email, Condition: bqExpiry(now.Add(ttl))},
	}
	if diff := cmp.Diff(want, bq.access("data-proj", "ds-1")); diff != "" {
		t.Errorf("applyBQDSChange(%q, %v) dataset access diff (-want +got):\n%s", email, roles, diff)
	}
}

func TestBQPolicyClient_SendsPolicyVersionAndEtag(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	var (
		gotGetVersion   string
		gotPatchVersion string
		gotIfMatch      string
		gotPatchBody    bigquery.Dataset
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			gotGetVersion = r.URL.Query().Get("accessPolicyVersion")
			resp := &bigquery.Dataset{
				Etag: "etag-1",
				Access: []*bigquery.DatasetAccess{
					{Role: "OWNER", SpecialGroup: "projectOwners"},
				},
			}
			if err := json.NewEncoder(w).Encode(resp); err != nil {
				t.Errorf("encoding GET dataset response failed: %v", err)
			}
		case http.MethodPatch:
			gotPatchVersion = r.URL.Query().Get("accessPolicyVersion")
			gotIfMatch = r.Header.Get("If-Match")
			if err := json.NewDecoder(r.Body).Decode(&gotPatchBody); err != nil {
				t.Errorf("decoding PATCH dataset request failed: %v", err)
			}
			if err := json.NewEncoder(w).Encode(&gotPatchBody); err != nil {
				t.Errorf("encoding PATCH dataset response failed: %v", err)
			}
		default:
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	client := newBQPolicyClient(t, srv.URL)

	const (
		email = "sa@example.iam.gserviceaccount.com"
		ttl   = 5 * time.Minute
	)
	if err := applyBQDSChange(context.Background(), client, email, "data-proj", "ds-1", []string{"roles/bigquery.dataViewer"}, ttl, &backoffState{}); err != nil {
		t.Fatalf("applyBQDSChange() failed: %v", err)
	}

	if gotGetVersion != "3" {
		t.Errorf("BQPolicyClient.Get() accessPolicyVersion = %q, want %q", gotGetVersion, "3")
	}
	if gotPatchVersion != "3" {
		t.Errorf("BQPolicyClient.Set() accessPolicyVersion = %q, want %q", gotPatchVersion, "3")
	}
	if gotIfMatch != "etag-1" {
		t.Errorf("BQPolicyClient.Set() If-Match = %q, want %q", gotIfMatch, "etag-1")
	}
	wantAccess := []*bigquery.DatasetAccess{
		{Role: "OWNER", SpecialGroup: "projectOwners"},
		{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(now.Add(ttl))},
	}
	if diff := cmp.Diff(wantAccess, gotPatchBody.Access); diff != "" {
		t.Errorf("BQPolicyClient.Set() patched access diff (-want +got):\n%s", diff)
	}
}

// TestApplyBQDSChange_ConcurrentUpdate checks that a grant built from a stale
// read does not overwrite an entry that another request wrote in between.
func TestApplyBQDSChange_ConcurrentUpdate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	const (
		email = "sa@example.iam.gserviceaccount.com"
		other = "other@example.iam.gserviceaccount.com"
		ttl   = 5 * time.Minute
	)

	// The server keeps one dataset. Like BigQuery, it accepts a patch only when
	// the If-Match header names the current etag.
	var (
		mu      sync.Mutex
		version = 1
		reads   int
		access  = []*bigquery.DatasetAccess{{Role: "OWNER", SpecialGroup: "projectOwners"}}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		etag := fmt.Sprintf("etag-%d", version)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			if err := json.NewEncoder(w).Encode(&bigquery.Dataset{Etag: etag, Access: access}); err != nil {
				t.Errorf("encoding GET dataset response failed: %v", err)
			}
			reads++
			if reads == 1 {
				// Another request changes the dataset right after the first read.
				access = append(access, &bigquery.DatasetAccess{Role: "READER", UserByEmail: other})
				version++
			}
		case http.MethodPatch:
			if r.Header.Get("If-Match") != etag {
				w.WriteHeader(http.StatusPreconditionFailed)
				fmt.Fprint(w, `{"error": {"code": 412, "message": "Precondition check failed."}}`)
				return
			}
			var ds bigquery.Dataset
			if err := json.NewDecoder(r.Body).Decode(&ds); err != nil {
				t.Errorf("decoding PATCH dataset request failed: %v", err)
			}
			access = ds.Access
			version++
			if err := json.NewEncoder(w).Encode(&ds); err != nil {
				t.Errorf("encoding PATCH dataset response failed: %v", err)
			}
		default:
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	client := newBQPolicyClient(t, srv.URL)

	roles := []string{"roles/bigquery.dataViewer"}
	state := &backoffState{}
	err := applyBQDSChange(context.Background(), client, email, "data-proj", "ds-1", roles, ttl, state)
	var gerr *googleapi.Error
	if !errors.As(err, &gerr) || gerr.Code != http.StatusPreconditionFailed {
		t.Fatalf("applyBQDSChange() after a concurrent update = %v, want HTTP status %d", err, http.StatusPreconditionFailed)
	}

	// The retry reads the dataset again and keeps the entry of the other request.
	if err := applyBQDSChange(context.Background(), client, email, "data-proj", "ds-1", roles, ttl, state); err != nil {
		t.Fatalf("applyBQDSChange() retry failed: %v", err)
	}

	want := []*bigquery.DatasetAccess{
		{Role: "OWNER", SpecialGroup: "projectOwners"},
		{Role: "READER", UserByEmail: other},
		{Role: "roles/bigquery.dataViewer", UserByEmail: email, Condition: bqExpiry(now.Add(ttl))},
	}
	mu.Lock()
	defer mu.Unlock()
	if diff := cmp.Diff(want, access); diff != "" {
		t.Errorf("dataset access after the retry diff (-want +got):\n%s", diff)
	}
}

func Test_applyBQChange_Errors(t *testing.T) {
	err503 := &googleapi.Error{
		Code:    503,
		Message: "503",
	}
	err400 := &googleapi.Error{
		Code:    400,
		Message: "400",
	}

	tests := []struct {
		name      string
		bq        BQPolicy
		state     *backoffState
		wantError bool
		errorType string
		wantState *backoffState
	}{
		{
			name:      "no error",
			bq:        &fakeBQ{getResponse: &bigquery.Dataset{}},
			state:     &backoffState{},
			wantError: false,
			wantState: &backoffState{},
		},
		{
			name:      "get 503 error",
			bq:        &fakeBQ{getResponseErr: err503},
			state:     &backoffState{},
			wantError: true,
			errorType: "*errors.errorString",
			wantState: &backoffState{},
		},
		{
			name:      "get 400 error",
			bq:        &fakeBQ{getResponseErr: err400},
			state:     &backoffState{},
			wantError: true,
			errorType: "*backoff.PermanentError",
			wantState: &backoffState{},
		},
		{
			name:      "no new error, different etag",
			bq:        &fakeBQ{getResponse: &bigquery.Dataset{Etag: "2"}},
			state:     &backoffState{failedEtag: "1", prevErr: err400},
			wantError: false,
			wantState: &backoffState{failedEtag: "1", prevErr: err400},
		},
		{
			name:      "no new error, same etag",
			bq:        &fakeBQ{getResponse: &bigquery.Dataset{Etag: "1"}},
			state:     &backoffState{failedEtag: "1", prevErr: err400},
			wantError: true,
			errorType: "*backoff.PermanentError",
			wantState: &backoffState{failedEtag: "1", prevErr: err400},
		},
		{
			name: "set 503 error",
			bq: &fakeBQ{
				getResponse:    &bigquery.Dataset{Etag: "1"},
				setResponseErr: err503,
			},
			state:     &backoffState{},
			wantError: true,
			errorType: "*googleapi.Error",
			wantState: &backoffState{failedEtag: "1", prevErr: err503},
		},
		{
			name: "set 400 error",
			bq: &fakeBQ{
				getResponse:    &bigquery.Dataset{Etag: "1"},
				setResponseErr: err400,
			},
			state:     &backoffState{},
			wantError: true,
			errorType: "*googleapi.Error",
			wantState: &backoffState{failedEtag: "1", prevErr: err400},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := &backoffState{
				failedEtag: tc.state.failedEtag,
				prevErr:    tc.state.prevErr,
			}
			got := applyBQDSChange(context.Background(), tc.bq, "email", "project", "ds", []string{"roles/bigquery.dataViewer"}, time.Hour, state)
			if tc.wantError != (got != nil) {
				t.Errorf("applyBQDSChange() wants error(%v)", tc.wantError)
			}

			if got != nil {
				errorType := reflect.TypeOf(got).String()
				if errorType != tc.errorType {
					t.Errorf("applyBQDSChange() error type=%s, wants %s", errorType, tc.errorType)
				}
			}

			if tc.wantState.failedEtag != state.failedEtag || tc.wantState.prevErr != state.prevErr {
				t.Errorf("state want: %v, got: %v", tc.wantState, state)
			}
		})
	}
}
