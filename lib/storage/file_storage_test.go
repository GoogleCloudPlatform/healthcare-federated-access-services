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
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang/protobuf/proto" /* copybara-comment */
	"github.com/GoogleCloudPlatform/healthcare-federated-access-services/lib/srcutil" /* copybara-comment: srcutil */
	cpb "github.com/GoogleCloudPlatform/healthcare-federated-access-services/proto/common/v1" /* copybara-comment: go_proto */
)

const (
	testConfigPath = "testdata/config"
	damService     = "dam"
	damMinService  = "dam-min"
)

type fsTest struct {
	testName     string
	serviceName  string
	path         string
	expectedPath string
}

func TestPath(t *testing.T) {
	tests := []fsTest{
		{
			testName:     "standard path",
			serviceName:  damService,
			path:         testConfigPath,
			expectedPath: srcutil.Path(filepath.Join(testConfigPath, damService)),
		},
		{
			testName:     "min service path",
			serviceName:  damMinService,
			path:         testConfigPath,
			expectedPath: srcutil.Path(filepath.Join(testConfigPath, damMinService)),
		},
	}

	for _, test := range tests {
		fs := NewFileStorage(test.serviceName, test.path)
		info := fs.Info()
		if info["path"] != test.expectedPath {
			t.Fatalf("test %q bad config path for service %q: want %q, got %q", test.testName, test.serviceName, test.expectedPath, info["path"])
		}
	}
}

func TestFileStorage_PathTraversal(t *testing.T) {
	fs := NewFileStorage("storage", "testdata")
	baseDir := fs.Info()["path"]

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
			// 1. Direct fname and historyName calls must stay strictly inside baseDir.
			for _, fn := range []string{
				fs.fname(tc.value, DefaultRealm, DefaultUser, testFileID, LatestRev),
				fs.fname(testStoreFileType, tc.value, DefaultUser, testFileID, LatestRev),
				fs.fname(testStoreFileType, DefaultRealm, tc.value, testFileID, LatestRev),
				fs.fname(testStoreFileType, DefaultRealm, DefaultUser, tc.value, LatestRev),
				fs.historyName(tc.value, DefaultRealm, DefaultUser, testFileID),
				fs.historyName(testStoreFileType, tc.value, DefaultUser, testFileID),
				fs.historyName(testStoreFileType, DefaultRealm, tc.value, testFileID),
				fs.historyName(testStoreFileType, DefaultRealm, DefaultUser, tc.value),
			} {
				if filepath.Dir(fn) != baseDir {
					t.Errorf("path escaped base directory: got %q (dir %q), want dir %q", fn, filepath.Dir(fn), baseDir)
				}
				if strings.Contains(filepath.Base(fn), "..") {
					t.Errorf("filename contains '..': %q", fn)
				}
			}

			// 2. Exists, Read, ReadTx, ReadHistory, ReadHistoryTx must reject traversal in any parameter.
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
				if exists, err := fs.Exists(ps.datatype, ps.realm, ps.user, ps.id, LatestRev); err == nil || exists {
					t.Errorf("Exists(%s=%q) succeeded: exists=%v, err=%v; want error", ps.paramName, tc.value, exists, err)
				}
				content := &cpb.TestPersona{}
				if err := fs.Read(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content); err == nil {
					t.Errorf("Read(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := fs.ReadTx(ps.datatype, ps.realm, ps.user, ps.id, LatestRev, content, nil); err == nil {
					t.Errorf("ReadTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				var history []proto.Message
				if err := fs.ReadHistory(ps.datatype, ps.realm, ps.user, ps.id, &history); err == nil {
					t.Errorf("ReadHistory(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
				if err := fs.ReadHistoryTx(ps.datatype, ps.realm, ps.user, ps.id, &history, nil); err == nil {
					t.Errorf("ReadHistoryTx(%s=%q) succeeded; want error", ps.paramName, tc.value)
				}
			}
		})
	}
}

func TestFileStorage_ReadInvalidJSONDoesNotLeakFileContent(t *testing.T) {
	tmpDir, err := ioutil.TempDir("", "file_storage_test")
	if err != nil {
		t.Fatalf("TempDir failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	serviceDir := filepath.Join(tmpDir, "ic")
	if err := os.MkdirAll(serviceDir, 0755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	secretMarker := "SUPER_SECRET_CREDENTIAL_VALUE_DO_NOT_LEAK"
	badFile := filepath.Join(serviceDir, "login_state_primary_badid_latest.json")
	if err := ioutil.WriteFile(badFile, []byte(`{"unexpectedField": "`+secretMarker+`"}`), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	fs := &FileStorage{
		service: "ic",
		path:    serviceDir,
		cache:   NewStorageCache(),
	}

	content := &cpb.TestPersona{}
	err = fs.Read("login_state", "primary", DefaultUser, "badid", LatestRev, content)
	if err == nil {
		t.Fatalf("Read() with invalid JSON proto fields succeeded; want error")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Errorf("Read() error leaked raw file contents: %v", err)
	}
}
