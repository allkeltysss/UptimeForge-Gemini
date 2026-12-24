package remnawave

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// Host mirrors the parts of HostsSchema (models/hosts.schema) that say where
// a subscription's config connects and how.
type Host struct {
	UUID          string  `json:"uuid"`
	ViewPosition  int     `json:"viewPosition"`
	Remark        string  `json:"remark"`
	Address       string  `json:"address"`
	Port          int     `json:"port"`
	SNI           *string `json:"sni"`
	Host          *string `json:"host"`
	ALPN          *string `json:"alpn"`
	IsDisabled    bool    `json:"isDisabled"`
	SecurityLayer string  `json:"securityLayer"` // DEFAULT (the inbound's), TLS or NONE
	Inbound       struct {
		ProfileUUID *string `json:"configProfileUuid"`
		InboundUUID *string `json:"configProfileInboundUuid"`
	} `json:"inbound"`
	Nodes []string `json:"nodes"`
}

// Hosts lists every host (GET /api/hosts/).
func (c *Client) Hosts(ctx context.Context) ([]Host, error) {
	return get[[]Host](ctx, c, "/api/hosts/", nil)
}

// SetHostAddress changes one host's address and nothing else (PATCH
// /api/hosts/): what the body leaves out, the panel keeps.
func (c *Client) SetHostAddress(ctx context.Context, uuid, address string) error {
	var got Host
	body := map[string]string{"uuid": uuid, "address": address}
	if err := c.do(ctx, http.MethodPatch, "/api/hosts/", nil, body, &got); err != nil {
		return err
	}
	if !strings.EqualFold(got.Address, address) {
		return fmt.Errorf("remnawave: PATCH /api/hosts/: the panel answered with address %q, not %q", got.Address, address)
	}
	return nil
}
