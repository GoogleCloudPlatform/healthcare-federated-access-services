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
	"testing"
	"time"

	"github.com/google/go-cmp/cmp" /* copybara-comment */
	"google.golang.org/api/bigquery/v2" /* copybara-comment: bigquery */
	"google.golang.org/api/cloudresourcemanager/v1" /* copybara-comment: cloudresourcemanager */
	"google.golang.org/api/option" /* copybara-comment: option */
	"google.golang.org/grpc" /* copybara-comment */
	"google.golang.org/protobuf/testing/protocmp" /* copybara-comment */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/clouds" /* copybara-comment: clouds */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/test/fakegrpc" /* copybara-comment: fakegrpc */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/test/fakeiam" /* copybara-comment: fakeiam */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/test/fakestore" /* copybara-comment: fakestore */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/timeutil" /* copybara-comment: timeutil */

	iamgrpcpb "google.golang.org/genproto/googleapis/iam/admin/v1" /* copybara-comment: iam_go_grpc */
	iamcredsgrpcpb "google.golang.org/genproto/googleapis/iam/credentials/v1" /* copybara-comment: iamcredentials_go_grpc */
	iamadmin "cloud.google.com/go/iam/admin/apiv1" /* copybara-comment */
	iamcreds "cloud.google.com/go/iam/credentials/apiv1" /* copybara-comment */
	gcs "google.golang.org/api/storage/v1" /* copybara-comment: storage */
	cpb "github.com/GoogleCloudPlatform/healthcare-federated-access-services/proto/common/v1" /* copybara-comment: go_proto */
)

func TestNew(t *testing.T) {
	store := fakestore.New()
	_ = MustNew(context.Background(), store, option.WithoutAuthentication(), option.WithGRPCDialOption(grpc.WithInsecure()))
}

func TestSAW_GetAccountKey(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	got, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params)
	if err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	want := &clouds.ResourceTokenResult{
		Format:     "",
		Account:    "ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com",
		AccountKey: "projects/fake-account-project/serviceAccounts/ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com/keys/fake-key-id-0/fake-private-key",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("saw.GetAccountKey() returned diff (-want +got):\n%s", diff)
	}
}

func TestSAW_MintTokenWithTTL(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	got, err := saw.MintTokenWithTTL(ctx, "fake-id", time.Minute, time.Hour, 100, params)
	if err != nil {
		t.Errorf("MintTokenWithTTL() failed: %v", err)
	}

	want := &clouds.ResourceTokenResult{
		Format:  "base64",
		Account: "ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com",
		Token:   "projects/-/serviceAccounts/ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com/token-0",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("saw.MintTokenWithTTL() returned diff (-want +got):\n%s", diff)
	}
}

func TestSAW_GetTokenMetadata(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	if _, err := saw.MintTokenWithTTL(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("MintTokenWithTTL() failed: %v", err)
	}

	got, err := saw.GetTokenMetadata(ctx, "fake-account-project", "fake-id", "fake-key-id-0")
	if err != nil {
		t.Errorf("GetTokenMetadata() failed: %v", err)
	}

	state := <-fix.credsSrv.State
	exp := timeutil.Time(state.Tokens[0].ExpireTime)
	want := &cpb.TokenMetadata{
		Name:     "fake-key-id-0",
		IssuedAt: timeutil.RFC3339(timeutil.TimestampProto(exp.Add(-1 * time.Minute))),
		Expires:  timeutil.RFC3339(timeutil.TimestampProto(exp.Add(24*time.Hour - time.Minute))),
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("saw.GetTokenMetadata() returned diff (-want +got):\n%s", diff)
	}
}

func TestSAW_ListTokenMetadata(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	if _, err := saw.MintTokenWithTTL(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("MintTokenWithTTL() failed: %v", err)
	}

	got, err := saw.ListTokenMetadata(ctx, "fake-account-project", "fake-id")
	if err != nil {
		t.Errorf("GetTokenMetadata() failed: %v", err)
	}

	state := <-fix.credsSrv.State
	exp := timeutil.Time(state.Tokens[0].ExpireTime)
	want := []*cpb.TokenMetadata{{
		Name:     "fake-key-id-0",
		IssuedAt: timeutil.RFC3339(timeutil.TimestampProto(exp.Add(-1 * time.Minute))),
		Expires:  timeutil.RFC3339(timeutil.TimestampProto(exp.Add(24*time.Hour - time.Minute))),
	}}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("saw.GetTokenMetadata() returned diff (-want +got):\n%s", diff)
	}
}

func TestSAW_DeleteTokens(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	if _, err := saw.MintTokenWithTTL(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("MintTokenWithTTL() failed: %v", err)
	}

	if err := saw.DeleteTokens(ctx, "fake-account-project", "fake-id", nil); err != nil {
		t.Errorf("DeleteTokens() failed: %v", err)
	}

	state := <-fix.iamSrv.State
	if len(state.Keys) != 0 {
		t.Errorf("saw.DeleteTokens() didn't delete the keys.")
	}
}

func TestSAW_GetServiceAccounts(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	nctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c, err := saw.GetServiceAccounts(nctx, "fake-account-project")
	if err != nil {
		t.Errorf("GetServiceAccounts() failed: %v", err)
	}

	var got []*clouds.Account
	for a := range c {
		got = append(got, a)
	}

	want := []*clouds.Account{{
		ID:          "ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com",
		DisplayName: "fake-id",
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("saw.GetServiceAccounts() returned diff (-want +got):\n%s", diff)
	}
}

func TestSAW_GetAccountKeyWithRoles_BQ(t *testing.T) {
	ctx := context.Background()

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)
	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items: []map[string]string{
			{"project": "fake-project-id",
				"dataset":     "fake-dataset",
				"job-project": "fake-job-project",
			}},
		Roles:          []string{"roles/bigquery.dataViewer"},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	gotCrm := fix.crm.crmState
	wantCrm := crmState{
		Bindings: []*cloudresourcemanager.Binding{{
			Members: []string{
				"serviceAccount:ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com",
			},
			Role: "roles/bigquery.user",
		}},
		Project: "fake-job-project",
	}
	if diff := cmp.Diff(wantCrm, gotCrm); diff != "" {
		t.Errorf("saw.GetAccountKeyWithRoles() returned diff (-wantCrm +gotCrm):\n%s", diff)
	}

	gotBq := fix.bqds.bqState.Access
	wantBq := []*bigquery.DatasetAccess{{
		Role:        "roles/bigquery.dataViewer",
		UserByEmail: "ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com",
		Condition: &bigquery.Expr{
			Title:      "Expiry",
			Expression: toExpiryConditionExpr(now.Add(time.Minute)),
		},
	}}
	if diff := cmp.Diff(wantBq, gotBq); diff != "" {
		t.Errorf("saw.GetAccountKeyWithRoles() returned diff (-wantBq +gotBq):\n%s", diff)
	}
}

func TestSAW_RemoveServiceAccount(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	if err := saw.RemoveServiceAccount(ctx, "fake-account-project", "fake-id"); err != nil {
		t.Errorf("RemoveServiceAccount() failed: %v", err)
	}
}

func TestSAW_ManageAccountKeys_RemovesExpiredKeys(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	defer cleanup()

	store := fakestore.New()
	saw := New(store, fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)

	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items:          []map[string]string{},
		Roles:          []string{},
		Scopes:         []string{"fake-scope"},
		BillingProject: "fake-billing-project",
	}

	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}
	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}
	if _, err := saw.GetAccountKey(ctx, "fake-id", time.Minute, time.Hour, 100, params); err != nil {
		t.Errorf("GetAccountKey() failed: %v", err)
	}

	active, removed, err := saw.ManageAccountKeys(ctx, "fake-project-id", EmailID("fake-project-id", "fake-id"), time.Minute, time.Hour, time.Now(), 2)
	if err != nil {
		t.Errorf("ManageAccountKeys() failed: %v", err)
	}
	if active != 2 || removed != 1 {
		t.Errorf("ManageAccountKeys() = active:%v, removed:%v, want active:%v, removed:%v", active, removed, 2, 1)
	}

	active, removed, err = saw.ManageAccountKeys(ctx, "fake-project-id", EmailID("fake-project-id", "fake-id"), time.Minute, time.Hour, time.Now().Add(48*time.Hour), 2)
	if err != nil {
		t.Errorf("ManageAccountKeys() failed: %v", err)
	}
	if active != 0 || removed != 2 {
		t.Errorf("ManageAccountKeys() = active:%v, removed:%v, want active:%v, removed:%v", active, removed, 0, 2)
	}
}

// Fix is a test fixture.
type Fix struct {
	rpc      *fakegrpc.Fake
	iam      *iamadmin.IamClient
	iamSrv   *fakeiam.Admin
	creds    *iamcreds.IamCredentialsClient
	credsSrv *fakeiam.Creds
	bqds     *fakeBQ
	crm      *fakeCRM
	gcs      *fakeGCS
}

func newFix(t *testing.T) (*Fix, func() error) {
	t.Helper()
	ctx := context.Background()
	var (
		err     error
		cleanup func() error
	)
	f := &Fix{
		bqds: &fakeBQ{
			bqState: bqState{},
			getResponse: &bigquery.Dataset{
				Access: []*bigquery.DatasetAccess{},
			},
		},
		crm: &fakeCRM{
			crmState: crmState{},
			getResponse: &cloudresourcemanager.Policy{
				Bindings: []*cloudresourcemanager.Binding{
					{
						Role:    "roles/bigquery.user",
						Members: []string{"serviceAccount:ie652a310ecf7b4ec1771e62d53609@fake-account-project.iam.gserviceaccount.com"},
					},
				},
			},
		},
		gcs:      &fakeGCS{},
		iamSrv:   fakeiam.NewAdmin(),
		credsSrv: fakeiam.NewCreds(),
	}
	f.rpc, cleanup = fakegrpc.New()
	iamgrpcpb.RegisterIAMServer(f.rpc.Server, f.iamSrv)
	iamcredsgrpcpb.RegisterIAMCredentialsServer(f.rpc.Server, f.credsSrv)

	f.rpc.Start()

	opts := []option.ClientOption{
		option.WithGRPCConn(f.rpc.Client),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithInsecure()),
	}

	f.iam, err = iamadmin.NewIamClient(ctx, opts...)
	if err != nil {
		t.Fatalf("iamadmin.NewService() failed: %v", err)
	}

	f.creds, err = iamcreds.NewIamCredentialsClient(ctx, opts...)
	if err != nil {
		t.Fatalf("iamcreds.NewIamCredentialsClient() failed: %v", err)
	}

	return f, cleanup
}

type fakeGCS struct {
	getResponse    *gcs.Policy
	getResponseErr error
	setResponseErr error
}

func (f *fakeGCS) Get(ctx context.Context, bkt string, billingProject string) (*gcs.Policy, error) {
	return f.getResponse, f.getResponseErr
}

func (f *fakeGCS) Set(ctx context.Context, bkt string, billingProject string, policy *gcs.Policy) error {
	return f.setResponseErr
}

type fakeBQ struct {
	getResponse    *bigquery.Dataset
	getResponseErr error
	setResponseErr error
	bqState        bqState
}

type bqState struct {
	Access []*bigquery.DatasetAccess
}

func (f *fakeBQ) Get(ctx context.Context, project string, dataset string) (*bigquery.Dataset, error) {
	return f.getResponse, f.getResponseErr
}

func (f *fakeBQ) Set(ctx context.Context, project string, dataset string, ds *bigquery.Dataset) error {
	for _, bqd := range ds.Access {
		a := &bigquery.DatasetAccess{
			Role:        bqd.Role,
			UserByEmail: bqd.UserByEmail,
			Condition:   bqd.Condition,
		}
		f.bqState.Access = append(f.bqState.Access, a)
	}
	return f.setResponseErr
}

type fakeCRM struct {
	getResponse    *cloudresourcemanager.Policy
	getResponseErr error
	setResponseErr error
	crmState       crmState
}

type crmState struct {
	Bindings []*cloudresourcemanager.Binding
	Project  string
}

func (f *fakeCRM) Get(ctx context.Context, project string) (*cloudresourcemanager.Policy, error) {
	return f.getResponse, f.getResponseErr
}

func (f *fakeCRM) Set(ctx context.Context, project string, policy *cloudresourcemanager.Policy) error {
	f.crmState.Project = project
	for _, binding := range policy.Bindings {
		b := &cloudresourcemanager.Binding{
			Role:    binding.Role,
			Members: binding.Members,
		}
		f.crmState.Bindings = append(f.crmState.Bindings, b)
	}
	return f.setResponseErr
}

// statefulBQ keeps the access lists of datasets in memory. Like BigQuery, it
// returns the three basic dataset roles under their legacy names.
type statefulBQ struct {
	datasets map[string]*bigquery.Dataset
}

func (s *statefulBQ) Get(ctx context.Context, project, dataset string) (*bigquery.Dataset, error) {
	ds, ok := s.datasets[project+"/"+dataset]
	if !ok {
		return &bigquery.Dataset{}, nil
	}
	return &bigquery.Dataset{Access: cloneBQAccess(ds.Access), Etag: ds.Etag}, nil
}

func (s *statefulBQ) Set(ctx context.Context, project, dataset string, ds *bigquery.Dataset) error {
	access := cloneBQAccess(ds.Access)
	for _, a := range access {
		switch a.Role {
		case "roles/bigquery.dataOwner":
			a.Role = "OWNER"
		case "roles/bigquery.dataEditor":
			a.Role = "WRITER"
		case "roles/bigquery.dataViewer":
			a.Role = "READER"
		}
	}
	s.datasets[project+"/"+dataset] = &bigquery.Dataset{Access: access, Etag: ds.Etag + "-next"}
	return nil
}

// access returns the stored access list of a dataset.
func (s *statefulBQ) access(project, dataset string) []*bigquery.DatasetAccess {
	ds, ok := s.datasets[project+"/"+dataset]
	if !ok {
		return nil
	}
	return ds.Access
}

func cloneBQAccess(access []*bigquery.DatasetAccess) []*bigquery.DatasetAccess {
	clone := make([]*bigquery.DatasetAccess, len(access))
	for i, a := range access {
		entry := *a
		clone[i] = &entry
	}
	return clone
}

// TestSAW_BQDatasetACL_ExpiresWithTTL checks through MintTokenWithTTL that a
// BigQuery dataset grant and its access token end at the requested TTL, that a
// later checkout by the same user renews the grant in place, and that a
// checkout by another user removes a grant that expired long ago.
func TestSAW_BQDatasetACL_ExpiresWithTTL(t *testing.T) {
	ctx := context.Background()

	fix, cleanup := newFix(t)
	t.Cleanup(func() {
		if err := cleanup(); err != nil {
			t.Errorf("cleanup() failed: %v", err)
		}
	})

	fakeNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return fakeNow }
	t.Cleanup(func() { timeNow = time.Now })

	bqStore := &statefulBQ{datasets: make(map[string]*bigquery.Dataset)}
	wh := New(fakestore.New(), fix.iam, fix.creds, fix.crm, fix.gcs, bqStore, nil)

	const (
		alice   = "alice|ic.example.org"
		bob     = "bob|ic.example.org"
		ttl     = 5 * time.Minute
		maxTTL  = 7 * 24 * time.Hour
		numKeys = 8
	)
	params := &clouds.ResourceTokenCreationParams{
		AccountProject: "fake-account-project",
		Items: []map[string]string{{
			"project":     "data-proj",
			"dataset":     "sensitive_dataset",
			"job-project": "job-proj",
		}},
		Roles:          []string{"roles/bigquery.dataViewer"},
		Scopes:         []string{"https://www.googleapis.com/auth/cloud-platform"},
		BillingProject: "fake-account-project",
	}

	// Alice checks out the dataset for five minutes.
	before := time.Now()
	resAlice, err := wh.MintTokenWithTTL(ctx, alice, ttl, maxTTL, numKeys, params)
	if err != nil {
		t.Fatalf("MintTokenWithTTL(%q, %v) failed: %v", alice, ttl, err)
	}
	want := []*bigquery.DatasetAccess{
		{Role: "READER", UserByEmail: resAlice.Account, Condition: bqExpiry(fakeNow.Add(ttl))},
	}
	if diff := cmp.Diff(want, bqStore.access("data-proj", "sensitive_dataset")); diff != "" {
		t.Errorf("MintTokenWithTTL(%q, %v) dataset access diff (-want +got):\n%s", alice, ttl, diff)
	}
	credsState := <-fix.credsSrv.State
	lifetime := timeutil.Time(credsState.Tokens[0].ExpireTime).Sub(before)
	fix.credsSrv.State <- credsState
	if lifetime < ttl-10*time.Second || lifetime > ttl+10*time.Second {
		t.Errorf("MintTokenWithTTL(%q, %v) access token lifetime = %v, want %v", alice, ttl, lifetime, ttl)
	}

	// Two hours later the grant has expired. Alice checks out the dataset again,
	// which renews the same entry although BigQuery returned its role as READER.
	fakeNow = fakeNow.Add(2 * time.Hour)
	if _, err := wh.MintTokenWithTTL(ctx, alice, ttl, maxTTL, numKeys, params); err != nil {
		t.Fatalf("MintTokenWithTTL(%q, %v) failed: %v", alice, ttl, err)
	}
	want = []*bigquery.DatasetAccess{
		{Role: "READER", UserByEmail: resAlice.Account, Condition: bqExpiry(fakeNow.Add(ttl))},
	}
	if diff := cmp.Diff(want, bqStore.access("data-proj", "sensitive_dataset")); diff != "" {
		t.Errorf("MintTokenWithTTL(%q, %v) dataset access after renewal diff (-want +got):\n%s", alice, ttl, diff)
	}

	// Two more hours later Bob checks out the dataset. The grant of Alice ran
	// out more than bqExpiredGrantRetention ago, so the update removes it.
	fakeNow = fakeNow.Add(2 * time.Hour)
	resBob, err := wh.MintTokenWithTTL(ctx, bob, ttl, maxTTL, numKeys, params)
	if err != nil {
		t.Fatalf("MintTokenWithTTL(%q, %v) failed: %v", bob, ttl, err)
	}
	want = []*bigquery.DatasetAccess{
		{Role: "READER", UserByEmail: resBob.Account, Condition: bqExpiry(fakeNow.Add(ttl))},
	}
	if diff := cmp.Diff(want, bqStore.access("data-proj", "sensitive_dataset")); diff != "" {
		t.Errorf("MintTokenWithTTL(%q, %v) dataset access diff (-want +got):\n%s", bob, ttl, diff)
	}
}

func TestSAW_GetAccessToken_Lifetime(t *testing.T) {
	tests := []struct {
		name string
		ttl  time.Duration
		want time.Duration
	}{
		{name: "minutes", ttl: 5 * time.Minute, want: 5 * time.Minute},
		{name: "one_hour", ttl: time.Hour, want: time.Hour},
		// IAM rejects a lifetime below one second.
		{name: "below_one_second", ttl: 500 * time.Millisecond, want: time.Second},
		// Without a TTL, IAM uses its default lifetime of one hour.
		{name: "no_ttl", ttl: 0, want: time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fix, cleanup := newFix(t)
			t.Cleanup(func() {
				if err := cleanup(); err != nil {
					t.Errorf("cleanup() failed: %v", err)
				}
			})
			wh := New(fakestore.New(), fix.iam, fix.creds, fix.crm, fix.gcs, fix.bqds, nil)
			params := &clouds.ResourceTokenCreationParams{
				AccountProject: "fake-account-project",
				Scopes:         []string{"fake-scope"},
			}

			before := time.Now()
			if _, err := wh.GetAccessToken(context.Background(), "fake-id", tc.ttl, params); err != nil {
				t.Fatalf("GetAccessToken(%v) failed: %v", tc.ttl, err)
			}
			state := <-fix.credsSrv.State
			got := timeutil.Time(state.Tokens[0].ExpireTime).Sub(before)
			fix.credsSrv.State <- state
			if got < tc.want-time.Second || got > tc.want+10*time.Second {
				t.Errorf("GetAccessToken(%v) token lifetime = %v, want %v", tc.ttl, got, tc.want)
			}
		})
	}
}
