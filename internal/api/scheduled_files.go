package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"mmpanel/internal/store"
)

const (
	scheduleFile  = "schedule.enc"
	scheduleKey   = "schedule.key"
	backupChunk   = 1 << 20
	backupHeader  = 36
	maxSealedSize = store.MaxRestoreSize + backupHeader + 16*(store.MaxRestoreSize/backupChunk)
)

var errBackupFiles = errors.New("无法读取或保存自动备份设置，请检查数据目录、权限和本机密钥")

// The portable database (including its settings table) must never contain
// these credentials, the host key, or instructions to send a backup elsewhere.
type backupState struct {
	Revision   string
	Daily      string
	Keep       int
	NextAt     int64
	Passphrase string
	Remote     backupR2
	Running    *backupRecord
	History    []backupRecord
}

type backupRecord struct {
	Name     string `json:"name"`
	Started  int64  `json:"started"`
	Finished int64  `json:"finished,omitempty"`
	Manual   bool   `json:"manual"`
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Local    bool   `json:"local"`
	R2       bool   `json:"r2"`
	Error    string `json:"error,omitempty"`
}

func (a *API) scheduleDir() string { return a.dbPath + ".backups" }

// Only use regular files in a private, non-symlink directory. Never recreate
// a missing key when an encrypted schedule exists.
func privateBackupPath(path string, directory bool) error {
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if (directory && !stat.IsDir()) || (!directory && !stat.Mode().IsRegular()) ||
		(runtime.GOOS != "windows" && stat.Mode().Perm()&0077 != 0) {
		return errBackupFiles
	}
	return nil
}

func writePrivateBackup(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".writing-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func localCipher(path string, create bool) (cipher.AEAD, error) {
	err := privateBackupPath(path, false)
	if create && os.IsNotExist(err) {
		key := make([]byte, 32)
		rand.Read(key)
		err = writePrivateBackup(path, key)
		clear(key)
	}
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errBackupFiles
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// A hostFile never enters snapshots. Its authenticated contents and its
// random host key have separate names, with scope limited to this controller.
type hostFile struct{ dir, name, key string }

func (h hostFile) read(v any) error {
	if err := privateBackupPath(h.dir, true); err != nil {
		return err
	}
	path := filepath.Join(h.dir, h.name)
	if err := privateBackupPath(path, false); err != nil {
		return err
	}
	c, err := localCipher(filepath.Join(h.dir, h.key), false)
	if err != nil {
		return errBackupFiles
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return errBackupFiles
	}
	plain, err := c.Open(nil, nil, data, []byte(h.name))
	if err != nil {
		return errBackupFiles
	}
	defer clear(plain)
	return json.Unmarshal(plain, v)
}

func (h hostFile) write(v any) error {
	if err := os.Mkdir(h.dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := privateBackupPath(h.dir, true); err != nil {
		return err
	}
	path := filepath.Join(h.dir, h.name)
	err := privateBackupPath(path, false)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	c, err := localCipher(filepath.Join(h.dir, h.key), os.IsNotExist(err))
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	defer clear(data)
	return writePrivateBackup(path, c.Seal(nil, nil, data, []byte(h.name)))
}

func (a *API) backupFile() hostFile {
	return hostFile{a.scheduleDir(), scheduleFile, scheduleKey}
}

func (a *API) loadBackupState() (backupState, error) {
	initial := backupState{Revision: "new", Daily: "03:00", Keep: 7}
	if a.dbPath == "" {
		return initial, errBackupFiles
	}
	var state backupState
	err := a.backupFile().read(&state)
	if os.IsNotExist(err) {
		return initial, nil
	}
	if err != nil || state.Revision == "" || state.Keep < 1 || state.Keep > 30 ||
		(state.Passphrase != "" && (!validBackupPassword(state.Passphrase) || state.NextAt <= 0)) {
		return initial, errBackupFiles
	}
	return state, nil
}

func (a *API) saveBackupState(s *backupState) error {
	if a.dbPath == "" {
		return errBackupFiles
	}
	return a.backupFile().write(s)
}

func validBackupPassword(s string) bool {
	// Web Crypto uses UTF-8, but the browser's maxlength counts UTF-16 units.
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) >= 12 && len(utf16.Encode([]rune(s))) <= 256
}

// Must remain compatible with backup-file.js v1. The header is authenticated
// with every chunk, and the per-file key uses a fresh 16-byte salt.
func sealSnapshot(out io.Writer, src io.Reader, size int64, password string) error {
	if size > store.MaxRestoreSize {
		return store.ErrRestoreTooLarge
	}
	if size < 100 || !validBackupPassword(password) {
		return store.ErrInvalidBackup
	}
	var header [backupHeader]byte
	copy(header[:], "MMPSNAP\x01")
	rand.Read(header[8:32])
	binary.BigEndian.PutUint32(header[32:], uint32(size))
	key, err := pbkdf2.Key(sha256.New, password, header[8:24], 600000, 32)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return err
	}
	c, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if _, err = out.Write(header[:]); err != nil {
		return err
	}
	var iv [12]byte
	copy(iv[:], header[24:32])
	buf := make([]byte, backupChunk+c.Overhead())
	defer clear(buf)
	for i := uint32(0); size > 0; i++ {
		chunk := buf[:min(size, backupChunk)]
		if _, err = io.ReadFull(src, chunk); err != nil {
			return err
		}
		binary.BigEndian.PutUint32(iv[8:], i)
		if _, err = out.Write(c.Seal(buf[:0], iv[:], chunk, header[:])); err != nil {
			return err
		}
		size -= int64(len(chunk))
	}
	return nil
}

func writeEncryptedSnapshot(path, snapshot, password string, record *backupRecord) error {
	src, err := os.Open(snapshot)
	if err != nil {
		return err
	}
	defer src.Close()
	stat, err := src.Stat()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	err = sealSnapshot(io.MultiWriter(f, sum), src, stat.Size(), password)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	record.Size = backupHeader + stat.Size() + 16*((stat.Size()+backupChunk-1)/backupChunk)
	record.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return nil
}

func (r backupRecord) verify(src io.Reader) bool {
	h := sha256.New()
	if r.Size <= 0 || r.Size > maxSealedSize {
		return false
	}
	n, err := io.Copy(h, io.LimitReader(src, r.Size+1))
	return err == nil && n == r.Size && hex.EncodeToString(h.Sum(nil)) == r.SHA256
}

func (r backupRecord) openVerified(dir string) (*os.File, error) {
	path := filepath.Join(dir, r.Name)
	if !validBackupName.MatchString(r.Name) || privateBackupPath(path, false) != nil {
		return nil, store.ErrInvalidBackup
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if r.verify(f) {
		if _, err = f.Seek(0, io.SeekStart); err == nil {
			return f, nil
		}
	}
	f.Close()
	return nil, store.ErrInvalidBackup
}
