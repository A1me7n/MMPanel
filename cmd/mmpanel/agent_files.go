package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"mmpanel/internal/api"
)

func agentFilesEnabled(endpoint string) bool {
	return runtime.GOOS == "linux" && vpsSecure(endpoint) && os.Getenv("MMPANEL_FILES_DISABLED") != "1"
}

func fileRevision(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

const maxAgentEntries = 500

// A single Agent owns a single workspace. Keep revision checks, rotation
// and capacity checks in the same critical section as the write.
var agentFilesMu sync.Mutex

// Reject linked existing ancestors before MkdirAll can create a missing
// directory through a link. The workspace itself must also be private.
func checkAgentBase(base string) error {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return fs.ErrPermission
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	for current := base; ; current = filepath.Dir(current) {
		_, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) && filepath.Dir(current) != current {
			continue
		}
		if err != nil {
			return err
		}
		clean, err := filepath.EvalSymlinks(current)
		if err != nil || clean != current {
			return fs.ErrPermission
		}
		return nil
	}
}

// Only descend into private directories. Pin the directory containing the
// requested file so subsequent operations never need a user-supplied path.
func agentDirectory(base, dir string) (*os.Root, error) {
	if err := checkAgentBase(base); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return nil, err
	}
	clean, err := filepath.EvalSymlinks(base)
	if err != nil || (runtime.GOOS == "linux" && clean != base) {
		return nil, fs.ErrPermission
	}
	info, err := os.Lstat(base)
	if err != nil || !info.IsDir() || !privateAgentFile(info) {
		return nil, fs.ErrPermission
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	if opened, err := r.Stat("."); err != nil || !os.SameFile(info, opened) || !privateAgentFile(opened) {
		r.Close()
		return nil, fs.ErrPermission
	}
	if dir != "" && dir != "." {
		for _, segment := range strings.Split(dir, "/") {
			info, err := r.Lstat(segment)
			if err != nil || !info.IsDir() || !privateAgentFile(info) {
				r.Close()
				return nil, fs.ErrPermission
			}
			sub, err := r.OpenRoot(segment)
			r.Close()
			if err != nil {
				return nil, err
			}
			if opened, err := sub.Stat("."); err != nil || !os.SameFile(info, opened) || !privateAgentFile(opened) {
				sub.Close()
				return nil, fs.ErrPermission
			}
			r = sub
		}
	}
	return r, nil
}

func agentFileOK(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0111 == 0 && privateAgentFile(info)
}
func readAgentFile(dir *os.Root, name string, tail bool) ([]byte, string) {
	info, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "missing"
	}
	if err != nil || !agentFileOK(info) {
		return nil, "path"
	}
	if !tail && info.Size() > api.FileLimit {
		return nil, "limit"
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, "path"
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !agentFileOK(opened) {
		return nil, "changed"
	}
	limit := int64(api.FileLimit)
	if tail {
		limit = 32 << 10
		if opened.Size() > limit {
			if _, err := f.Seek(-limit, io.SeekEnd); err != nil {
				return nil, "path"
			}
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, "path"
	}
	if int64(len(data)) > limit {
		return nil, "limit"
	}
	return data, ""
}

func writeAgentFile(dir *os.Root, name string, data []byte, create bool) error {
	tmp := ".pending-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if create {
		return dir.Link(tmp, name)
	}
	return dir.Rename(tmp, name)
}

// Count the same visible entries for both listing and creation. Hidden
// rollback files never count toward the quota. Existing oversized directories
// remain readable and existing files can still be edited or rolled back.
func scanAgentDirectory(r *os.Root, parent string, listing bool) api.FileReport {
	f, err := r.Open(".")
	if err != nil {
		return api.FileReport{Error: "path"}
	}
	defer f.Close()
	var out api.FileReport
	count := 0
	for {
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return api.FileReport{Error: "path"}
		}
		for _, e := range entries {
			if !api.ValidAgentPath(path.Join(parent, e.Name())) {
				continue
			}
			s, err := r.Lstat(e.Name())
			if err != nil || !(s.IsDir() && privateAgentFile(s) || agentFileOK(s)) {
				continue
			}
			count++
			if !listing {
				if count >= maxAgentEntries {
					return api.FileReport{Error: "limit"}
				}
				continue
			}
			if count > maxAgentEntries {
				out.Truncated = true
				break
			}
			out.Items = append(out.Items, api.FileItem{Name: e.Name(), Directory: s.IsDir(), Size: s.Size(), Mode: fmt.Sprintf("%04o", s.Mode().Perm()), Modified: s.ModTime().Unix()})
		}
		if out.Truncated || err == io.EOF {
			break
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Directory != b.Directory {
			return a.Directory
		}
		return a.Name < b.Name
	})
	return out
}

func manageFiles(base string, q *api.FileRequest) api.FileReport {
	fail := func(code string) api.FileReport { return api.FileReport{Error: code} }
	if !q.Valid() {
		return fail("path")
	}
	agentFilesMu.Lock()
	defer agentFilesMu.Unlock()
	parent, name := path.Dir(q.Path), path.Base(q.Path)
	if q.Action == "list" {
		parent = q.Path
	}
	r, err := agentDirectory(base, parent)
	if err != nil {
		return fail("path")
	}
	defer r.Close()
	switch q.Action {
	case "list":
		return scanAgentDirectory(r, parent, true)
	case "mkdir":
		if check := scanAgentDirectory(r, parent, false); check.Error != "" {
			return check
		}
		if err := r.Mkdir(name, 0700); err != nil {
			return fail("write")
		}
		return api.FileReport{}
	}
	old, reason := readAgentFile(r, name, q.Action == "tail")
	if reason == "missing" && q.Action == "save" && q.Revision == "new" {
		if check := scanAgentDirectory(r, parent, false); check.Error != "" {
			return check
		}
		if err := writeAgentFile(r, name, q.Data, true); err != nil {
			return fail("write")
		}
		return api.FileReport{Revision: fileRevision(q.Data)}
	}
	if reason != "" {
		return fail(reason)
	}
	backup := ".previous-" + fileRevision([]byte(name))
	if q.Action == "read" || q.Action == "tail" {
		b, err := r.Lstat(backup)
		return api.FileReport{Data: old, Text: utf8.Valid(old) && !strings.ContainsRune(string(old), 0), Revision: fileRevision(old), Previous: err == nil && agentFileOK(b)}
	}
	if q.Revision != fileRevision(old) {
		return fail("changed")
	}
	data := q.Data
	if q.Action == "restore" {
		data, reason = readAgentFile(r, backup, false)
		if reason != "" {
			return fail(reason)
		}
	}
	if q.Action == "save" && fileRevision(data) == q.Revision {
		return api.FileReport{Revision: q.Revision}
	}
	if err := writeAgentFile(r, backup, old, false); err != nil {
		return fail("write")
	}
	current, reason := readAgentFile(r, name, false)
	if reason != "" || fileRevision(current) != q.Revision {
		return fail("changed")
	}
	if err := writeAgentFile(r, name, data, false); err != nil {
		return fail("write")
	}
	return api.FileReport{Revision: fileRevision(data), Previous: true}
}
