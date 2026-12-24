package notify

import (
	"strings"
	"testing"
	"time"
)

func TestFailoverText(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for _, lang := range []string{"ru", "en"} {
		f := &Formatter{Lang: lang, Loc: time.UTC}
		for _, k := range []string{"switched", "stuck", "down", "failed", "recovered", "spares_out", "panel"} {
			for _, s := range []string{f.Failover(FailoverNotice{Kind: k, Node: "DE", At: at}), f.RichFailover(FailoverNotice{Kind: k, Node: "DE", At: at})} {
				if strings.HasPrefix(s, "<b></b>") || strings.HasPrefix(s, "<h3></h3>") || strings.Contains(s, "%!") {
					t.Errorf("%s %s: %s", lang, k, s)
				}
			}
		}
	}
	n := FailoverNotice{Kind: "switched", Node: "DE <1>", From: "198.51.100.1", To: "198.51.100.2", Hosts: []string{"🇩🇪 A&B"}, Alive: 2, At: at,
		Points: []BanPoint{{Name: "Дом", State: "blackhole"}}, Error: "b: remnawave: PATCH /api/hosts/: HTTP 403: no"}
	s := (&Formatter{Lang: "ru", Loc: time.UTC}).Failover(n)
	for _, want := range []string{"DE &lt;1&gt;", "<code>198.51.100.1</code> → <code>198.51.100.2</code>", "🇩🇪 A&amp;B", "осталось: 2", "Дом: нет TCP (бан IP)", "нужны права", "после обновления подписки", "24.12 09:00"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in:\n%s", want, s)
		}
	}
}
