// SPDX-License-Identifier: Apache-2.0

package events

import (
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"golang.org/x/net/http2/hpack"
)

// directionForPair gives the request and the response of a pair the same
// service-relative direction, from the SSL call each was seen on.
func TestDirectionForPair(t *testing.T) {
	cases := []struct {
		name    string
		content akinet.ParsedNetworkContent
		wireDir uint8
		want    akinet.NetTrafficDirection
	}{
		{"request read: the service is the server", akinet.HTTPRequest{}, DirIngress, akinet.DirectionInbound},
		{"response written: the service is the server", akinet.HTTPResponse{}, DirEgress, akinet.DirectionInbound},
		{"request written: the service is the client", akinet.HTTPRequest{}, DirEgress, akinet.DirectionOutbound},
		{"response read: the service is the client", akinet.HTTPResponse{}, DirIngress, akinet.DirectionOutbound},
		{"not HTTP", akinet.HTTP2ConnectionPreface{}, DirIngress, akinet.DirectionUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := directionForPair(c.content, c.wireDir); got != c.want {
				t.Errorf("directionForPair = %v, want %v", got, c.want)
			}
		})
	}
}

// Through the adapter, over HTTP/1.1 and HTTP/2: a pod that reads the request
// and writes the response is the server (inbound, captured); a pod that
// writes the request and reads the response is the client (outbound, which
// the DaemonSet drops before upload). Both messages of the pair must agree,
// or half a client's call would be uploaded as a fake endpoint.
func TestAdapter_PairDirection(t *testing.T) {
	h1Request := []byte("GET /orders/7 HTTP/1.1\r\nHost: shop\r\n\r\n")
	h1Response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
	h2Request := append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "shop"},
		{Name: ":path", Value: "/orders/7"},
	})...)
	h2Response := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":status", Value: "204"},
	})

	protocols := []struct {
		name          string
		request, resp []byte
	}{
		{"HTTP/1.1", h1Request, h1Response},
		{"HTTP/2", h2Request, h2Response},
	}
	roles := []struct {
		name        string
		requestDir  uint8
		responseDir uint8
		want        akinet.NetTrafficDirection
	}{
		{"server", DirIngress, DirEgress, akinet.DirectionInbound},
		{"client", DirEgress, DirIngress, akinet.DirectionOutbound},
	}
	for _, p := range protocols {
		for _, r := range roles {
			t.Run(p.name+" "+r.name, func(t *testing.T) {
				a, out := newTestAdapter(t)
				feed(t, a, 100, 0xA1, r.requestDir, p.request)
				feed(t, a, 100, 0xA1, r.responseDir, p.resp)

				var sawRequest, sawResponse bool
				deadline := time.After(2 * time.Second)
				for !sawRequest || !sawResponse {
					select {
					case pnt := <-out:
						switch pnt.Content.(type) {
						case akinet.HTTPRequest:
							sawRequest = true
						case akinet.HTTPResponse:
							sawResponse = true
						default:
							t.Fatalf("unexpected %T", pnt.Content)
						}
						if pnt.Direction != r.want {
							t.Errorf("%T: Direction = %v, want %v", pnt.Content, pnt.Direction, r.want)
						}
					case <-deadline:
						t.Fatalf("timed out: request seen %v, response seen %v", sawRequest, sawResponse)
					}
				}
			})
		}
	}
}
