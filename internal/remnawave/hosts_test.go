package remnawave

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The host list as contract 3.4 answers it, and an address change that sends
// nothing but the address: any other field in the body would overwrite the
// admin's own.
func TestHosts(t *testing.T) {
	const host = `{"uuid":"h1","viewPosition":2,"remark":"🇩🇪 DE","address":"203.0.113.1","port":443,"path":null,"sni":"a.example, b.example","host":null,"alpn":null,
"fingerprint":"chrome","isDisabled":false,"securityLayer":"DEFAULT","xHttpExtraParams":null,"muxParams":null,"sockoptParams":null,"finalMask":null,
"inbound":{"configProfileUuid":"p1","configProfileInboundUuid":"i1"},"serverDescription":null,"tags":["A"],"isHidden":false,"overrideSniFromAddress":false,
"keepSniBlank":false,"vlessRouteId":null,"shuffleHost":false,"mihomoX25519":false,"nodes":["n1"],"xrayJsonTemplateUuid":null,"excludedInternalSquads":[]}`
	var body map[string]any
	deny, stale := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/api/hosts/" || r.Header.Get("Authorization") != "Bearer tok":
			http.NotFound(w, r)
		case r.Method == http.MethodGet:
			io.WriteString(w, `{"response":[`+host+`]}`)
		case r.Method == http.MethodPatch && deny:
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Forbidden resource","errorCode":"E000"}`)
		case r.Method == http.MethodPatch:
			body = nil
			_ = json.NewDecoder(r.Body).Decode(&body)
			out := host
			if !stale {
				out = strings.Replace(host, "203.0.113.1", body["address"].(string), 1)
			}
			io.WriteString(w, `{"response":`+out+`}`)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	ctx := context.Background()
	hosts, err := c.Hosts(ctx)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("%+v %v", hosts, err)
	}
	if h := hosts[0]; h.UUID != "h1" || h.Address != "203.0.113.1" || h.Port != 443 || *h.SNI != "a.example, b.example" || *h.Inbound.InboundUUID != "i1" || h.SecurityLayer != "DEFAULT" {
		t.Fatalf("%+v", h)
	}
	if err := c.SetHostAddress(ctx, "h1", "203.0.113.2"); err != nil {
		t.Fatal(err)
	}
	if len(body) != 2 || body["uuid"] != "h1" || body["address"] != "203.0.113.2" {
		t.Fatalf("the body: %v", body)
	}
	stale = true
	if err := c.SetHostAddress(ctx, "h1", "203.0.113.3"); err == nil {
		t.Fatal("an answer with the old address was taken for a change")
	}
	deny = true
	var ae *APIError
	if err := c.SetHostAddress(ctx, "h1", "203.0.113.2"); !errors.As(err, &ae) || ae.Status != 403 {
		t.Fatalf("403: %v", err)
	}
}
