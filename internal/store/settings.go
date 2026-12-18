package store

import (
	"database/sql"
	"strconv"
)

// ReadSetting 区分未配置与读取失败，认证流程不得把数据库错误当作未开启两步验证。
func (s *Store) ReadSetting(key string) (string, error) {
	var value string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

// SetSettings 一次提交相关设置，防止只更新了部分字段。
func (s *Store) SetSettings(values map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range values {
		if _, err := tx.Exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UnsetTemplate 只取消指定模板的默认状态，保留其他模板。
func (s *Store) UnsetTemplate(id int64) error {
	_, err := s.db.Exec("DELETE FROM settings WHERE key='clash_template_id' AND value=?", strconv.FormatInt(id, 10))
	return err
}
