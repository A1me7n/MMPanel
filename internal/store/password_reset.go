package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type localMaintenanceDB struct {
	*sql.DB
	path     string
	original os.FileInfo
}

// Never use Open for local CLI recovery. It creates databases and applies
// migrations even for a typo or when recovering an older panel.
func openLocalMaintenanceDB(path string) (*localMaintenanceDB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(absolute)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil, errors.New("未找到已有的 MMPanel 数据库，请用 --data 指定主控数据目录")
	}
	if !ownsPasswordDatabase(fi) {
		return nil, errors.New("请使用数据库所属的系统账号执行操作，标准安装使用 sudo -u mmpanel")
	}
	uri := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(absolute), "/"), RawQuery: "mode=rw&_pragma=busy_timeout(5000)&_pragma=trusted_schema(OFF)&_txlock=immediate"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &localMaintenanceDB{db, absolute, fi}, nil
}

func (db *localMaintenanceDB) verify() error {
	current, err := os.Lstat(db.path)
	if err != nil || !os.SameFile(db.original, current) || !ownsPasswordDatabase(current) {
		return errors.New("数据库文件已变化，请重新核对后再操作")
	}
	return nil
}

// ResetLocalPassword is only for the local CLI.
func ResetLocalPassword(path, username string, prompt func(string) ([]byte, error)) error {
	db, err := openLocalMaintenanceDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := checkResetAllowed(db); err != nil {
		return err
	}
	var login VerifiedLogin
	var name string
	if username == "" {
		var count int
		if err := db.QueryRow("SELECT count(*) FROM admins").Scan(&count); err != nil {
			return errors.New("无法读取管理员，请检查数据库和访问权限")
		}
		if count > 1 {
			return errors.New("存在多个管理员，请用 --admin 指定要重置的用户名")
		}
	}
	err = db.QueryRow("SELECT id,username,password_hash FROM admins WHERE (?='' OR username=?) LIMIT 1", username, username).Scan(&login.id, &name, &login.hash)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("没有找到对应的管理员，未创建账号")
	}
	if err != nil || login.id <= 0 || strings.TrimSpace(name) == "" {
		return errors.New("管理员记录不可用，请检查数据库")
	}
	// Never hold the SQLite write lock while waiting for a human or hashing.
	password, err := prompt(name)
	defer clear(password)
	if err != nil {
		return err
	}
	if !utf8.Valid(password) || utf8.RuneCount(password) < 6 || len(bytes.TrimSpace(password)) == 0 || bytes.ContainsAny(password, "\x00\r\n") {
		return errors.New("新密码至少 6 个字符，不能全为空白或包含换行、空字符")
	}
	if err := db.verify(); err != nil {
		return err
	}
	s := &Store{db: db.DB}
	return s.changePassword(login, password, name, "local")
}

func checkResetAllowed(q interface{ QueryRow(string, ...any) *sql.Row }) error {
	var raw string
	err := q.QueryRow("SELECT value FROM settings WHERE key=?", restorePlanKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("无法读取主控数据库，请检查路径及读写权限: %w", err)
	}
	var plan RestorePlan
	if json.Unmarshal([]byte(raw), &plan) != nil || !plan.valid() {
		return errors.New("数据库恢复计划异常，请先检查恢复状态")
	}
	if plan.State == "pending" {
		return errors.New("数据库已安排恢复，请先完成或取消恢复，再重置密码")
	}
	return nil
}
