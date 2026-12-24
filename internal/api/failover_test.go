package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The spare IPs page: admins set the pools and switch by hand, viewers only
// read, and the panel's own refusal reaches the admin.
func TestFailoverAPI(t *testing.T) {
	addr, deny := "198.51.100.1", false
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/hosts/" {
			io.WriteString(w, `{"response":[]}`)
			return
		}
		if r.Method == http.MethodPatch {
			if deny {
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"message":"no such right"}`)
				return
			}
			var b struct{ Address string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			addr = b.Address
			fmt.Fprintf(w, `{"response":{"uuid":"h","remark":"DE","address":%q,"port":443}}`, addr)
			return
		}
		fmt.Fprintf(w, `{"response":[{"uuid":"h","remark":"DE","address":%q,"port":443}]}`, addr)
	}))
	defer panel.Close()
	_, srv, _ := startHub(t)
	c := newClient(t, srv.URL)
	setupAdmin(c)

	type view struct {
		Configured bool `json:"configured"`
		Settings   struct {
			Pools []struct {
				Node string   `json:"node"`
				IPs  []string `json:"ips"`
			} `json:"pools"`
		} `json:"settings"`
	}
	var v view
	if code := c.do("GET", "/api/v1/failover", nil, &v); code != 200 || v.Configured || v.Settings.Pools == nil {
		t.Fatalf("empty: %d %+v", code, v)
	}
	if code := c.do("PUT", "/api/v1/settings", map[string]any{"remnawave": map[string]any{"url": panel.URL, "token": "t"}}, nil); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	set := func(ips ...string) map[string]any {
		return map[string]any{"pools": []map[string]any{{"node": "n1", "enabled": true, "ips": ips}}}
	}
	if code := c.do("PUT", "/api/v1/failover", set("de.example"), nil); code != 400 {
		t.Fatalf("a name for an address: %d", code)
	}
	if code := c.do("PUT", "/api/v1/failover", set("198.51.100.1", "198.51.100.2"), &v); code != 200 || !v.Configured || len(v.Settings.Pools) != 1 || len(v.Settings.Pools[0].IPs) != 2 {
		t.Fatalf("save: %d %+v", code, v)
	}
	sw := map[string]string{"from": "198.51.100.1", "to": "198.51.100.2"}
	deny = true
	var e struct{ Error string }
	if code := c.do("POST", "/api/v1/failover/n1/switch", sw, &e); code != 502 || e.Error == "" {
		t.Fatalf("a refusal: %d %+v", code, e)
	}
	deny = false
	if code := c.do("POST", "/api/v1/failover/nope/switch", sw, nil); code != 404 {
		t.Fatalf("an unknown node: %d", code)
	}
	if code := c.do("POST", "/api/v1/failover/n1/switch", sw, nil); code != 200 || addr != "198.51.100.2" {
		t.Fatalf("switch: %d %s", code, addr)
	}
	if code := c.do("POST", "/api/v1/failover/n1/switch", sw, nil); code != 400 {
		t.Fatalf("nothing to move: %d", code)
	}

	viewer := viewerClient(c)
	if code := viewer.do("GET", "/api/v1/failover", nil, &v); code != 200 {
		t.Fatalf("viewer reads: %d", code)
	}
	for _, r := range [][2]string{{"PUT", "/api/v1/failover"}, {"POST", "/api/v1/failover/n1/run"}, {"POST", "/api/v1/failover/n1/switch"}} {
		if code := viewer.do(r[0], r[1], sw, nil); code != 403 {
			t.Errorf("viewer %s %s: %d", r[0], r[1], code)
		}
	}
}
