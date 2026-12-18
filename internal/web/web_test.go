package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedPanel(t *testing.T) {
	for _, tc := range []struct {
		path, kind string
		status     int
	}{
		{"/", "text/html", 200},
		{"/assets/app.js", "text/javascript", 200},
		{"/assets/panel.css", "text/css", 200},
		{"/assets/mark.svg", "image/svg+xml", 200},
		{"/assets/", "", 404},
		{"/assets/../index.html", "", 404},
		{"/api/missing", "", 404},
	} {
		r := httptest.NewRecorder()
		Serve(r, httptest.NewRequest("GET", tc.path, nil))
		if r.Code != tc.status || !strings.HasPrefix(r.Header().Get("Content-Type"), tc.kind) {
			t.Errorf("GET %s returned %d %q", tc.path, r.Code, r.Header().Get("Content-Type"))
		}
	}
}
