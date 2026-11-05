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

// Package storage provides storage for IC and DAM.
package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func checkFile(path string) error {
	_, err := os.Stat(path)
	return err
}

func validatePathComponents(components ...string) error {
	for _, c := range components {
		if strings.Contains(c, "/") || strings.Contains(c, "\\") || strings.Contains(c, "..") || strings.Contains(c, "\x00") {
			return fmt.Errorf("invalid storage path component %q", c)
		}
	}
	return nil
}

func sanitizeComponent(s string) string {
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "..", "_")
	s = strings.ReplaceAll(s, "\x00", "_")
	return s
}

func (f *FileStorage) fname(datatype, realm, user, id string, rev int64) string {
	r := LatestRevName
	if rev > 0 {
		r = fmt.Sprintf("%06d", rev)
	}
	name := fmt.Sprintf("%s_%s%s_%s_%s.json", sanitizeComponent(datatype), sanitizeComponent(realm), UserFragment(sanitizeComponent(user)), sanitizeComponent(id), r)
	return filepath.Join(f.path, filepath.Base(name))
}

func (f *FileStorage) historyName(datatype, realm, user, id string) string {
	name := fmt.Sprintf("%s_%s%s_%s_%s.json", sanitizeComponent(datatype), sanitizeComponent(realm), UserFragment(sanitizeComponent(user)), sanitizeComponent(id), HistoryRevName)
	return filepath.Join(f.path, filepath.Base(name))
}
