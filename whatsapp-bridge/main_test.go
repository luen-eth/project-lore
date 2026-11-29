package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

func TestBridgeStoreAndProtocol(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "whatsapp", "device.db")
	var out bytes.Buffer

	ctx := context.Background()
	b, err := newBridge(ctx, dbPath, &out)
	if err != nil {
		t.Fatalf("newBridge failed: %v", err)
	}

	status := b.handle(ctx, Command{ID: "s1", Cmd: "status"})
	if !status.OK || status.LoggedIn || status.Connected {
		t.Fatalf("unexpected initial status: %+v", status)
	}

	// Send while disconnected fails cleanly.
	send := b.handle(ctx, Command{ID: "m1", Cmd: "send", To: "+900001234567", Text: "Merhaba"})
	if send.OK || !strings.Contains(send.Error, "not connected") {
		t.Fatalf("expected not connected error, got: %+v", send)
	}

	// Invalid phone for pairing fails before touching the network.
	pair := b.handle(ctx, Command{ID: "p1", Cmd: "pair_phone", Phone: "123"})
	if pair.OK {
		t.Fatalf("expected invalid phone error")
	}

	// Target parsing and content extraction.
	jid, phone, err := parseTargetJID("+90 000 123-4567")
	if err != nil || jid.String() != "900001234567@s.whatsapp.net" || phone != "+900001234567" {
		t.Fatalf("parseTargetJID mismatch: %v %s %v", jid, phone, err)
	}

	txt, media, reply := extractContent(&waE2E.Message{
		ExtendedTextMessage: &waE2E.ExtendedTextMessage{
			Text: proto.String("Test cevap"),
			ContextInfo: &waE2E.ContextInfo{
				StanzaID: proto.String("orig-1"),
			},
		},
	})
	if txt != "Test cevap" || media != "" || reply != "orig-1" {
		t.Fatalf("extractContent mismatch: %q %q %q", txt, media, reply)
	}

	// Sent-ID tracking distinguishes bridge-sent messages from phone-sent self messages.
	b.markSent("MSG-42")
	if !b.wasSentByBridge("MSG-42") || b.wasSentByBridge("MSG-OTHER") {
		t.Fatalf("sent ID tracking failed")
	}

	// Emit writes valid JSON line.
	out.Reset()
	b.emitState("disconnected")
	var evt map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &evt); err != nil {
		t.Fatalf("invalid emitted json: %v", err)
	}
	if evt["event"] != "state" || evt["state"] != "disconnected" {
		t.Fatalf("unexpected state event: %+v", evt)
	}

	// Ensure JID AD-stripping works as expected.
	ad := types.JID{User: "900001234567", RawAgent: 0, Device: 3, Server: types.DefaultUserServer}
	if got := resolvePhone(ctx, nil, ad, types.EmptyJID); got != "+900001234567" {
		t.Fatalf("resolvePhone failed: %s", got)
	}
}
