package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// FailoverNotice is what the replacement of banned addresses has to say. It
// goes where the bans go (EventBans): a type of its own would mean one more
// route to set for the same people.
type FailoverNotice struct {
	Kind     string // switched, stuck, down, failed, recovered, spares_out or panel
	Node     string
	From, To string
	Hosts    []string   // the panel's hosts that moved
	Points   []BanPoint // what the points saw of From
	Spares   int        // how many other addresses the node has
	Alive    int        // how many of them still get through (switched)
	Error    string
	At       time.Time
}

var failoverTexts = map[string]map[string]string{
	"ru": {
		"h_switched": "🔁 Забаненный IP заменён", "h_stuck": "🆘 IP забанен, заменить не на что", "h_down": "⚫ Похоже, лежит сам сервер",
		"h_failed": "⚠️ IP забанен, но панель не приняла замену", "h_recovered": "🟢 IP снова проходит", "h_spares_out": "🪫 Живых запасных IP не осталось",
		"h_panel": "⚠️ Автозамена IP не работает: панель не отдаёт хосты",
		"hosts":   "Хосты", "alive": "Живых запасных осталось: %d", "error": "Ошибка", "points": "Точки",
		"n_switched": "Клиенты перейдут на новый IP после обновления подписки.", "n_stuck": "Не проходит ни один из запасных (%d). Хосты не менялись.",
		"n_alone": "Запасных IP у ноды нет. Хосты не менялись.", "n_down": "Не отвечает ни один IP, и панель потеряла связь с нодой. Хосты не менялись.",
		"n_failed": "Попробую снова при следующей проверке.", "n_spares_out": "Текущий IP работает, но все запасные (%d) забанены: при бане заменить будет не на что.",
		"n_rights": "Токену Remnawave нужны права на хосты: чтение и изменение.",
	},
	"en": {
		"h_switched": "🔁 A banned IP was replaced", "h_stuck": "🆘 The IP is banned and there is nothing to replace it with", "h_down": "⚫ The server itself seems down",
		"h_failed": "⚠️ The IP is banned, but the panel did not take the change", "h_recovered": "🟢 The IP gets through again", "h_spares_out": "🪫 No working spare IPs left",
		"h_panel": "⚠️ IP failover is not working: the panel does not list its hosts",
		"hosts":   "Hosts", "alive": "Working spares left: %d", "error": "Error", "points": "Points",
		"n_switched": "Clients move to the new IP when they update the subscription.", "n_stuck": "None of the spares (%d) gets through. The hosts were not changed.",
		"n_alone": "The node has no spare IPs. The hosts were not changed.", "n_down": "No IP answers and the panel lost the node. The hosts were not changed.",
		"n_failed": "Trying again on the next check.", "n_spares_out": "The IP in use works, but every spare (%d) is banned: after a ban there would be nothing to switch to.",
		"n_rights": "The Remnawave token needs the rights to list and update hosts.",
	},
}

// failoverLines are the card's paragraphs after the heading.
func (f *Formatter) failoverLines(n FailoverNotice) (string, []string) {
	d, ok := failoverTexts[f.Lang]
	if !ok {
		d = failoverTexts["en"]
	}
	var lines []string
	if n.Node != "" {
		lines = append(lines, "<b>"+esc(n.Node)+"</b>")
	}
	switch {
	case n.To != "":
		lines = append(lines, "<code>"+esc(n.From)+"</code> → <code>"+esc(n.To)+"</code>")
	case n.From != "":
		lines = append(lines, "<code>"+esc(n.From)+"</code>")
	}
	if len(n.Hosts) > 0 {
		const most = 20
		hosts := n.Hosts
		more := ""
		if len(hosts) > most {
			hosts, more = hosts[:most], fmt.Sprintf(" +%d", len(hosts)-most)
		}
		lines = append(lines, d["hosts"]+": "+esc(strings.Join(hosts, ", "))+more)
	}
	if n.Kind == "switched" {
		lines = append(lines, fmt.Sprintf(d["alive"], n.Alive))
	}
	if n.Error != "" {
		msg := n.Error
		if r := []rune(msg); len(r) > 500 {
			msg = string(r[:500]) + "…"
		}
		lines = append(lines, d["error"]+": "+esc(msg))
		if strings.Contains(n.Error, "HTTP 403") || strings.Contains(n.Error, "HTTP 401") {
			lines = append(lines, d["n_rights"])
		}
	}
	switch n.Kind {
	case "stuck":
		if n.Spares == 0 {
			lines = append(lines, d["n_alone"])
		} else {
			lines = append(lines, fmt.Sprintf(d["n_stuck"], n.Spares))
		}
	case "spares_out":
		lines = append(lines, fmt.Sprintf(d["n_spares_out"], n.Spares))
	case "switched", "down", "failed":
		lines = append(lines, d["n_"+n.Kind])
	}
	return d["h_"+n.Kind], lines
}

// Failover renders the notice as Telegram HTML.
func (f *Formatter) Failover(n FailoverNotice) string {
	head, lines := f.failoverLines(n)
	d := f.banDict()
	out := append([]string{"<b>" + head + "</b>"}, lines...)
	if len(n.Points) > 0 {
		out = append(out, "", d["points"]+" ("+esc(n.From)+"):")
		for _, p := range n.Points {
			out = append(out, "• "+f.banPoint(p, d))
		}
	}
	return strings.Join(append(out, "", "🕓 "+f.banAt(n.At)), "\n")
}

// RichFailover is the same as a rich message.
func (f *Formatter) RichFailover(n FailoverNotice) string {
	head, lines := f.failoverLines(n)
	d := f.banDict()
	var b strings.Builder
	b.WriteString("<h3>" + head + "</h3>")
	for _, l := range lines {
		b.WriteString("<p>" + l + "</p>")
	}
	if len(n.Points) > 0 {
		b.WriteString("<table bordered striped compact>")
		for _, p := range n.Points {
			b.WriteString("<tr><td>" + esc(p.Name) + "</td><td>" + banState(p, d) + "</td></tr>")
		}
		b.WriteString("</table>")
	}
	b.WriteString("<p>🕓 " + f.banAt(n.At) + "</p>")
	return b.String()
}

func (t *Telegram) NotifyFailover(ctx context.Context, n FailoverNotice) error {
	to := t.route(EventBans, nil)
	if to.off {
		return nil
	}
	_, err := t.sendCard(ctx, to, t.f.RichFailover(n), t.f.Failover(n), to.silent, nil)
	return err
}
