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

package storage

import (
	"context"
	"testing"

	"github.com/golang/protobuf/proto" /* copybara-comment */
	cpb "github.com/GoogleCloudPlatform/healthcare-federated-access-services/proto/common/v1" /* copybara-comment: go_proto */
)

const (
	testStoreFileType = "store"
	testFileID        = "main"
)

func TestMemoryStorageDelete(t *testing.T) {
	store := NewMemoryStorage("storage", "testdata")
	content := &cpb.TestPersona{}
	if err := store.Read(testStoreFileType, DefaultRealm, DefaultUser, testFileID, LatestRev, content); err != nil {
		t.Errorf("reading default file: want success, got error: %v", err)
	}
	if err := store.Delete(testStoreFileType, DefaultRealm, DefaultUser, testFileID, LatestRev); err != nil {
		t.Errorf("deleting default file: want success, got error: %v", err)
	}
	if err := store.Read(testStoreFileType, DefaultRealm, DefaultUser, testFileID, LatestRev, content); err == nil {
		t.Errorf("reading deleted file: want error, got success")
	}
}

func TestMemoryStorageMultiRead(t *testing.T) {
	store := NewMemoryStorage("ic-min", "testdata/config")
	results, err := store.MultiReadTx(AccountDatatype, "test", MatchAllUsers, MatchAllIDs, nil, 0, 100, &cpb.Account{}, nil)
	if err != nil {
		t.Fatalf("MultiReadTx() failed: %v", err)
	}
	want := 4
	if len(results.Entries) != want {
		t.Errorf("MultiReadTx() length results mismatch: got %d, want %d", len(results.Entries), want)
	}
	if results.MatchCount != want {
		t.Errorf("MultiReadTx() MatchCount mismatch: got %d, want %d", results.MatchCount, want)
	}
	got := 0
	for i, entry := range results.Entries {
		if entry.Item == nil {
			t.Fatalf("MultiReadTx() invalid results: index %v item is nil", i)
		}
		if _, ok := entry.Item.(*cpb.Account); !ok {
			t.Fatalf("MultiReadTx() invalid results: index %v item is not an account", i)
		}
		got++
	}
}

func TestMemoryStorageWipe(t *testing.T) {
	realm := "test"
	user := "admin"
	ctx := context.Background()
	store := NewMemoryStorage("ic-min", "testdata/config")
	account := &cpb.Account{}
	if err := store.Read(AccountDatatype, realm, DefaultUser, user, LatestRev, account); err != nil {
		t.Fatalf("Read(%q, default, %q, %q, ...): %v", AccountDatatype, realm, user, err)
	}
	if _, err := store.Wipe(ctx, realm, 0, 0); err != nil {
		t.Fatalf("Wipe() realm %q error: %v", realm, err)
	}
	if !store.wipedRealms[realm] {
		t.Fatalf("Wipe() wiped realm %q not marked as wiped to avoid future file reads", realm)
	}
	if err := store.Read(AccountDatatype, realm, DefaultUser, user, LatestRev, account); err == nil || !ErrNotFound(err) {
		t.Fatalf("Read(%q, default, %q, %q, ...) after Wipe(): expected not found, got %v", AccountDatatype, realm, user, err)
	}
}

func TestMemoryStorage_PathTraversal(t *testing.T) {
	store := NewMemoryStorage("storage", "testdata")

	traversalInputs := []struct {
		name  string
		value string
	}{
		{name: "cross_dir_unix", value: "../../dam/secrets_primary_main"},
		{name: "cross_dir_windows", value: "..\\..\\dam\\secrets_primary_main"},
		{name: "same_dir_prefix_truncation", value: "../secrets_primary_main"},
		{name: "relative_dot_slash", value: "./secrets_primary_main"},
		{name: "forward_slash", value: "foo/bar"},
		{name: "backslash", value: "foo\\bar"},
		{name: "double_dot_only", value: ".."},
		{name: "embedded_double_dot", value: "foo..bar"},
		{name: "null_byte", value: "main\x00"},
	}

	for _, tc := range traversalInputs {
		t.Run(tc.name, func(t *testing.T) {
			paramSets := []struct {
				paramName                 string
				datatype, realm, user, id string
			}{
				{"datatype", tc.value, DefaultRealm, DefaultUser, testFileID},
				{"realm", testStoreFileType, tc.value, DefaultUser, testFileID},
				{"user", testStoreFileType, DefaultRealm, tc.value, testFileID},
				{"id", testStoreFileType, DefaultRealm, DefaultUser, tc.value},
			}

			for _, ps := range paramSets {
				if exists, err := store.Exists(ps.datatype, ps.realm, ps.user, ps.id, LatestRev); err == nil || exists {
					t.Errorf("Exists(%s=%q) succeeded: exists=%v, err=%v; want error", ps.paramName, tc.value, exists, err)
				}
				content := &cpb.TestPersona{}
				if err := store.Read(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content); err == nil {
					t.Errorf("Read(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.ReadTx(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content, nil); err == nil {
					t.Errorf("ReadTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if _, err := store.MultiReadTx(ps.datatype, ps.realm, ps.user, ps.id, nil, 0, 10, content, nil); err == nil {
					t.Errorf("MultiReadTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				var history []proto.Message
				if err := store.ReadHistory(ps.datatype, ps.realm, ps.user, ps.id, &history); err == nil {
					t.Errorf("ReadHistory(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.ReadHistoryTx(ps.datatype, ps.realm, ps.user, ps.id, &history, nil); err == nil {
					t.Errorf("ReadHistoryTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.Write(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content, &cpb.HistoryEntry{}); err == nil {
					t.Errorf("Write(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.WriteTx(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content, &cpb.HistoryEntry{}, nil); err == nil {
					t.Errorf("WriteTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.Delete(ps.datatype, ps.realm, ps.user, ps.id, LatestRev); err == nil {
					t.Errorf("Delete(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := store.DeleteTx(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, nil); err == nil {
					t.Errorf("DeleteTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if ps.paramName != "id" {
					if err := store.MultiDeleteTx(ps.datatype, ps.realm, ps.user, nil); err == nil {
						t.Errorf("MultiDeleteTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
					}
				}
			}
		})
	}
}
