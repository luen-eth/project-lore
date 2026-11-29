// lore-whatsapp bridges WhatsApp Web Multi-Device (whatsmeow, pure Go SQLite)
// to Lore over newline-delimited JSON on stdin/stdout.
//
// Commands on stdin:
//
//	{"id":"1","cmd":"status"}
//	{"id":"2","cmd":"connect"}          // auto-connects when already paired; emits QR codes otherwise
//	{"id":"3","cmd":"login_qr"}         // starts QR pairing (disconnects/reconnects if needed)
//	{"id":"4","cmd":"pair_phone","phone":"+900001234567"} // 8-char phone pairing code
//	{"id":"5","cmd":"send","to":"+900001234567","text":"Merhaba","reply_to":""}
//	{"id":"6","cmd":"disconnect"}
//	{"id":"7","cmd":"logout"}
//	{"id":"9","cmd":"send_file","to":"+900001234567","path":"/data/...","file_name":"a.pdf","mime":"application/pdf","text":"caption"}
//	{"id":"8","cmd":"resolve_lid","phone":"+900001234567"} // the number's hidden @lid address ("" if unknown)
//
// Events on stdout:
//
//	{"event":"state","state":"disconnected|connecting|qr|connected|logged_out","jid":"...","phone":"+...","push_name":"..."}
//	{"event":"qr","code":"..."}
//	{"event":"pairing_code","code":"ABCD-1234","phone":"+..."}
//	{"event":"message","msg_id":"...","chat_jid":"...","phone":"+...","sender_phone":"+...","sender_lid":"...@lid","chat_lid":"...@lid","is_from_me":false,"from_bridge":false,"is_group":false,"is_history":false,"push_name":"...","text":"...","media_kind":"","reply_to_id":"","timestamp":"2026-...Z"}
package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
	_ "modernc.org/sqlite"
)

type Command struct {
	ID      string `json:"id"`
	Cmd     string `json:"cmd"`
	Phone   string `json:"phone,omitempty"`
	To      string `json:"to,omitempty"`
	Text    string `json:"text,omitempty"`
	ReplyTo string `json:"reply_to,omitempty"`
	// send_file: a file lore wrote for the bridge, its name and type.
	Path     string `json:"path,omitempty"`
	FileName string `json:"file_name,omitempty"`
	Mime     string `json:"mime,omitempty"`
}

type Reply struct {
	ID          string `json:"id"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	State       string `json:"state,omitempty"`
	Connected   bool   `json:"connected,omitempty"`
	LoggedIn    bool   `json:"logged_in,omitempty"`
	JID         string `json:"jid,omitempty"`
	Phone       string `json:"phone,omitempty"`
	PushName    string `json:"push_name,omitempty"`
	PairingCode string `json:"pairing_code,omitempty"`
	MsgID       string `json:"msg_id,omitempty"`
	ChatJID     string `json:"chat_jid,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
	LID         string `json:"lid,omitempty"`
}

type Bridge struct {
	dbPath    string
	container *sqlstore.Container

	mu        sync.Mutex
	cli       *whatsmeow.Client
	state     string
	lastQR    string
	qrReadyCh chan struct{}

	outMu sync.Mutex
	out   io.Writer

	sentMu  sync.Mutex
	sentIDs map[string]time.Time
}

func newBridge(ctx context.Context, dbPath string, out io.Writer) (*Bridge, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create whatsapp dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)", filepath.ToSlash(dbPath))
	rawDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	rawDB.SetMaxOpenConns(1)
	container := sqlstore.NewWithDB(rawDB, "sqlite3", nil)
	if err := container.Upgrade(ctx); err != nil {
		_ = rawDB.Close()
		return nil, fmt.Errorf("upgrade whatsmeow store: %w", err)
	}
	_ = os.Chmod(dbPath, 0o600)

	b := &Bridge{
		dbPath:    dbPath,
		container: container,
		state:     "disconnected",
		out:       out,
		sentIDs:   make(map[string]time.Time),
	}
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bridge) initClient(ctx context.Context) error {
	device, err := b.container.GetFirstDevice(ctx)
	if err != nil {
		return fmt.Errorf("get device: %w", err)
	}
	cli := whatsmeow.NewClient(device, nil)
	cli.AddEventHandler(b.onEvent)
	b.cli = cli
	return nil
}

func (b *Bridge) emit(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, _ = b.out.Write(append(data, '\n'))
}

func (b *Bridge) markSent(id string) {
	b.sentMu.Lock()
	defer b.sentMu.Unlock()
	now := time.Now()
	for k, t := range b.sentIDs {
		if now.Sub(t) > 10*time.Minute {
			delete(b.sentIDs, k)
		}
	}
	b.sentIDs[id] = now
}

func (b *Bridge) wasSentByBridge(id string) bool {
	b.sentMu.Lock()
	defer b.sentMu.Unlock()
	_, ok := b.sentIDs[id]
	return ok
}

func (b *Bridge) selfInfoLocked() (jidStr, phone, pushName string, loggedIn, connected bool) {
	if b.cli == nil {
		return "", "", "", false, false
	}
	connected = b.cli.IsConnected()
	if b.cli.Store != nil && b.cli.Store.ID != nil {
		loggedIn = true
		id := b.cli.Store.ID.ToNonAD()
		jidStr = id.String()
		if id.Server == types.DefaultUserServer && id.User != "" {
			phone = "+" + digitsOnly(id.User)
		}
		pushName = b.cli.Store.PushName
	}
	return
}

func (b *Bridge) emitState(state string) {
	b.mu.Lock()
	b.state = state
	jidStr, phone, pushName, loggedIn, connected := b.selfInfoLocked()
	b.mu.Unlock()
	b.emit(map[string]any{
		"event":     "state",
		"state":     state,
		"connected": connected,
		"logged_in": loggedIn,
		"jid":       jidStr,
		"phone":     phone,
		"push_name": pushName,
	})
}

func (b *Bridge) connectLocked(ctx context.Context, forceQR bool) error {
	if b.cli == nil {
		if err := b.initClient(ctx); err != nil {
			return err
		}
	}
	if b.cli.IsConnected() {
		if !forceQR || b.cli.Store.ID != nil {
			return nil
		}
		b.cli.Disconnect()
	}

	if b.cli.Store.ID == nil {
		qrChan, err := b.cli.GetQRChannel(context.Background())
		if err != nil && !errors.Is(err, whatsmeow.ErrQRStoreContainsID) {
			return fmt.Errorf("qr channel: %w", err)
		}
		ready := make(chan struct{})
		b.qrReadyCh = ready
		b.state = "connecting"
		if err := b.cli.Connect(); err != nil {
			return fmt.Errorf("connect: %w", err)
		}
		var once sync.Once
		go func() {
			for item := range qrChan {
				switch item.Event {
				case "code":
					b.mu.Lock()
					b.lastQR = item.Code
					b.state = "qr"
					b.mu.Unlock()
					once.Do(func() { close(ready) })
					b.emit(map[string]any{
						"event": "qr",
						"code":  item.Code,
					})
				case "success":
					b.mu.Lock()
					b.lastQR = ""
					b.mu.Unlock()
					once.Do(func() { close(ready) })
					b.emitState("connected")
				default:
					b.mu.Lock()
					b.lastQR = ""
					b.mu.Unlock()
					once.Do(func() { close(ready) })
					b.emitState("disconnected")
				}
			}
		}()
		return nil
	}

	b.state = "connecting"
	if err := b.cli.Connect(); err != nil {
		b.state = "disconnected"
		return fmt.Errorf("connect: %w", err)
	}
	return nil
}

func (b *Bridge) handle(ctx context.Context, cmd Command) Reply {
	switch cmd.Cmd {
	case "status":
		b.mu.Lock()
		state := b.state
		jidStr, phone, pushName, loggedIn, connected := b.selfInfoLocked()
		b.mu.Unlock()
		return Reply{
			ID:        cmd.ID,
			OK:        true,
			State:     state,
			Connected: connected,
			LoggedIn:  loggedIn,
			JID:       jidStr,
			Phone:     phone,
			PushName:  pushName,
		}

	case "connect", "login_qr":
		b.mu.Lock()
		err := b.connectLocked(ctx, cmd.Cmd == "login_qr")
		state := b.state
		jidStr, phone, pushName, loggedIn, connected := b.selfInfoLocked()
		b.mu.Unlock()
		if err != nil {
			return Reply{ID: cmd.ID, OK: false, Error: err.Error()}
		}
		return Reply{
			ID:        cmd.ID,
			OK:        true,
			State:     state,
			Connected: connected,
			LoggedIn:  loggedIn,
			JID:       jidStr,
			Phone:     phone,
			PushName:  pushName,
		}

	case "pair_phone":
		digits := digitsOnly(cmd.Phone)
		if len(digits) < 7 || len(digits) > 15 {
			return Reply{ID: cmd.ID, OK: false, Error: "enter the phone number with country code, e.g. +900001234567"}
		}
		b.mu.Lock()
		if b.cli != nil && b.cli.Store != nil && b.cli.Store.ID != nil {
			b.mu.Unlock()
			return Reply{ID: cmd.ID, OK: false, Error: "already signed in to WhatsApp; log out first to pair another number"}
		}
		if err := b.connectLocked(ctx, false); err != nil {
			b.mu.Unlock()
			return Reply{ID: cmd.ID, OK: false, Error: err.Error()}
		}
		ready := b.qrReadyCh
		cli := b.cli
		b.mu.Unlock()

		if ready != nil {
			select {
			case <-ready:
			case <-time.After(15 * time.Second):
			case <-ctx.Done():
				return Reply{ID: cmd.ID, OK: false, Error: "cancelled"}
			}
		}
		pairCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		code, err := cli.PairPhone(pairCtx, digits, true, whatsmeow.PairClientChrome, "Chrome (Linux)")
		if err != nil {
			return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("pair phone failed: %v", err)}
		}
		normPhone := "+" + digits
		b.emit(map[string]any{
			"event": "pairing_code",
			"code":  code,
			"phone": normPhone,
		})
		return Reply{
			ID:          cmd.ID,
			OK:          true,
			Phone:       normPhone,
			PairingCode: code,
		}

	case "send":
		text := strings.TrimSpace(cmd.Text)
		if text == "" {
			return Reply{ID: cmd.ID, OK: false, Error: "message text is empty"}
		}
		targetJID, normPhone, err := parseTargetJID(cmd.To)
		if err != nil {
			return Reply{ID: cmd.ID, OK: false, Error: err.Error()}
		}
		b.mu.Lock()
		cli := b.cli
		b.mu.Unlock()
		if cli == nil || !cli.IsConnected() || cli.Store == nil || cli.Store.ID == nil {
			return Reply{ID: cmd.ID, OK: false, Error: "WhatsApp is not connected"}
		}
		msgID := cli.GenerateMessageID()
		b.markSent(string(msgID))

		var waMsg *waE2E.Message
		if strings.TrimSpace(cmd.ReplyTo) != "" {
			waMsg = &waE2E.Message{
				ExtendedTextMessage: &waE2E.ExtendedTextMessage{
					Text: proto.String(text),
					ContextInfo: &waE2E.ContextInfo{
						StanzaID: proto.String(strings.TrimSpace(cmd.ReplyTo)),
					},
				},
			}
		} else {
			waMsg = &waE2E.Message{
				Conversation: proto.String(text),
			}
		}
		sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, err := cli.SendMessage(sendCtx, targetJID, waMsg, whatsmeow.SendRequestExtra{ID: msgID})
		if err != nil {
			return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("send failed: %v", err)}
		}
		ts := resp.Timestamp.UTC().Format(time.RFC3339)
		return Reply{
			ID:        cmd.ID,
			OK:        true,
			MsgID:     string(msgID),
			ChatJID:   targetJID.ToNonAD().String(),
			Phone:     normPhone,
			Timestamp: ts,
		}

	case "send_file":
		return b.sendFile(ctx, cmd)

	case "resolve_lid":
		// The hidden @lid address WhatsApp uses for a phone number, so lore can
		// recognise a sender whose number the message did not carry.
		_, normPhone, err := parseTargetJID(cmd.Phone)
		if err == nil && normPhone == "" {
			err = errors.New("resolve_lid needs a phone number")
		}
		if err != nil {
			return Reply{ID: cmd.ID, OK: false, Error: err.Error()}
		}
		b.mu.Lock()
		cli := b.cli
		b.mu.Unlock()
		if cli == nil || cli.Store == nil || cli.Store.ID == nil {
			return Reply{ID: cmd.ID, OK: false, Error: "WhatsApp is not linked"}
		}
		lid := lookupLID(ctx, cli, normPhone)
		return Reply{ID: cmd.ID, OK: true, Phone: normPhone, LID: lid}

	case "disconnect":
		b.mu.Lock()
		if b.cli != nil {
			b.cli.Disconnect()
		}
		b.lastQR = ""
		b.state = "disconnected"
		b.mu.Unlock()
		b.emitState("disconnected")
		return Reply{ID: cmd.ID, OK: true, State: "disconnected"}

	case "logout":
		b.mu.Lock()
		cli := b.cli
		b.mu.Unlock()
		if cli != nil && cli.Store != nil && cli.Store.ID != nil {
			logoutCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_ = cli.Logout(logoutCtx)
			cancel()
			cli.Disconnect()
		}
		b.mu.Lock()
		b.lastQR = ""
		b.state = "logged_out"
		_ = b.initClient(ctx)
		b.mu.Unlock()
		b.emitState("logged_out")
		return Reply{ID: cmd.ID, OK: true, State: "logged_out"}

	default:
		return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("unknown command: %s", cmd.Cmd)}
	}
}

func (b *Bridge) onEvent(rawEvt any) {
	switch evt := rawEvt.(type) {
	case *events.Connected:
		b.mu.Lock()
		b.lastQR = ""
		b.mu.Unlock()
		b.emitState("connected")

	case *events.Disconnected:
		b.emitState("disconnected")

	case *events.LoggedOut:
		b.mu.Lock()
		b.lastQR = ""
		_ = b.initClient(context.Background())
		b.mu.Unlock()
		b.emitState("logged_out")

	case *events.PairSuccess:
		b.mu.Lock()
		b.lastQR = ""
		b.mu.Unlock()
		b.emitState("connected")

	case *events.Message:
		b.handleMessageEvent(evt)
	}
}

func (b *Bridge) handleMessageEvent(evt *events.Message) {
	if evt == nil || evt.Info.Chat.Server == types.BroadcastServer || evt.Info.Chat.Server == types.NewsletterServer {
		return
	}
	unwrapped := evt.UnwrapRaw()
	text, mediaKind, replyTo := extractContent(unwrapped.Message)
	if text == "" && mediaKind == "" {
		return
	}

	b.mu.Lock()
	cli := b.cli
	b.mu.Unlock()

	ctx := context.Background()
	senderPhone := resolvePhone(ctx, cli, evt.Info.Sender, evt.Info.SenderAlt)
	var peerPhone string
	if evt.Info.IsGroup {
		peerPhone = senderPhone
	} else if evt.Info.IsFromMe {
		peerPhone = resolvePhone(ctx, cli, evt.Info.Chat, evt.Info.RecipientAlt)
	} else {
		peerPhone = resolvePhone(ctx, cli, evt.Info.Chat, evt.Info.SenderAlt)
		if peerPhone == "" {
			peerPhone = senderPhone
		}
	}

	chatJID := evt.Info.Chat.ToNonAD()
	if !evt.Info.IsGroup && peerPhone != "" {
		chatJID = types.NewJID(strings.TrimPrefix(peerPhone, "+"), types.DefaultUserServer)
	}

	senderLID := firstLID(evt.Info.Sender, evt.Info.SenderAlt)
	chatLID := ""
	if !evt.Info.IsGroup {
		if evt.Info.IsFromMe {
			chatLID = firstLID(evt.Info.Chat, evt.Info.RecipientAlt)
		} else {
			chatLID = firstLID(evt.Info.Chat, evt.Info.SenderAlt)
		}
	}

	fromBridge := b.wasSentByBridge(string(evt.Info.ID))
	b.emit(map[string]any{
		"event":        "message",
		"msg_id":       string(evt.Info.ID),
		"chat_jid":     chatJID.String(),
		"phone":        peerPhone,
		"sender_phone": senderPhone,
		"sender_lid":   senderLID,
		"chat_lid":     chatLID,
		"is_from_me":   evt.Info.IsFromMe,
		"from_bridge":  fromBridge,
		"is_group":     evt.Info.IsGroup,
		"is_history":   evt.SourceWebMsg != nil,
		"push_name":    evt.Info.PushName,
		"text":         text,
		"media_kind":   mediaKind,
		"reply_to_id":  replyTo,
		"timestamp":    evt.Info.Timestamp.UTC().Format(time.RFC3339),
	})
}

func resolvePhone(ctx context.Context, cli *whatsmeow.Client, primary, alt types.JID) string {
	for _, candidate := range []types.JID{primary, alt} {
		if candidate.Server == types.DefaultUserServer && candidate.User != "" {
			d := digitsOnly(candidate.User)
			if d != "" {
				return "+" + d
			}
		}
	}
	if cli != nil && cli.Store != nil && cli.Store.LIDs != nil {
		for _, candidate := range []types.JID{primary, alt} {
			if candidate.Server == types.HiddenUserServer && candidate.User != "" {
				if pn, err := cli.Store.LIDs.GetPNForLID(ctx, candidate.ToNonAD()); err == nil && pn.User != "" {
					d := digitsOnly(pn.User)
					if d != "" {
						return "+" + d
					}
				}
			}
		}
	}
	return ""
}

// maxFileBytes caps what lore may send as one WhatsApp file.
const maxFileBytes = 64 << 20

// sendFile uploads the file at cmd.Path and sends it to cmd.To: as a photo
// for JPEG, PNG and WebP, as a document otherwise. cmd.Text is the caption.
func (b *Bridge) sendFile(ctx context.Context, cmd Command) Reply {
	targetJID, normPhone, err := parseTargetJID(cmd.To)
	if err != nil {
		return Reply{ID: cmd.ID, OK: false, Error: err.Error()}
	}
	info, err := os.Stat(cmd.Path)
	if err != nil || !info.Mode().IsRegular() {
		return Reply{ID: cmd.ID, OK: false, Error: "the file to send is missing"}
	}
	if info.Size() == 0 || info.Size() > maxFileBytes {
		return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("a WhatsApp file must be 1 byte to %d MB", maxFileBytes>>20)}
	}
	data, err := os.ReadFile(cmd.Path)
	if err != nil {
		return Reply{ID: cmd.ID, OK: false, Error: "reading the file to send failed"}
	}
	b.mu.Lock()
	cli := b.cli
	b.mu.Unlock()
	if cli == nil || !cli.IsConnected() || cli.Store == nil || cli.Store.ID == nil {
		return Reply{ID: cmd.ID, OK: false, Error: "WhatsApp is not connected"}
	}
	mime := strings.TrimSpace(cmd.Mime)
	if mime == "" {
		mime = "application/octet-stream"
	}
	name := strings.TrimSpace(cmd.FileName)
	if name == "" {
		name = "file"
	}
	caption := strings.TrimSpace(cmd.Text)
	asPhoto := mime == "image/jpeg" || mime == "image/png" || mime == "image/webp"
	uploadCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	mediaType := whatsmeow.MediaDocument
	if asPhoto {
		mediaType = whatsmeow.MediaImage
	}
	up, err := cli.Upload(uploadCtx, data, mediaType)
	if err != nil {
		return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("upload failed: %v", err)}
	}
	var waMsg *waE2E.Message
	if asPhoto {
		img := &waE2E.ImageMessage{
			URL:           proto.String(up.URL),
			DirectPath:    proto.String(up.DirectPath),
			MediaKey:      up.MediaKey,
			Mimetype:      proto.String(mime),
			FileEncSHA256: up.FileEncSHA256,
			FileSHA256:    up.FileSHA256,
			FileLength:    proto.Uint64(up.FileLength),
		}
		if caption != "" {
			img.Caption = proto.String(caption)
		}
		waMsg = &waE2E.Message{ImageMessage: img}
	} else {
		doc := &waE2E.DocumentMessage{
			URL:           proto.String(up.URL),
			DirectPath:    proto.String(up.DirectPath),
			MediaKey:      up.MediaKey,
			Mimetype:      proto.String(mime),
			FileEncSHA256: up.FileEncSHA256,
			FileSHA256:    up.FileSHA256,
			FileLength:    proto.Uint64(up.FileLength),
			FileName:      proto.String(name),
			Title:         proto.String(name),
		}
		if caption != "" {
			doc.Caption = proto.String(caption)
		}
		waMsg = &waE2E.Message{DocumentMessage: doc}
	}
	msgID := cli.GenerateMessageID()
	b.markSent(string(msgID))
	sendCtx, cancelSend := context.WithTimeout(ctx, 30*time.Second)
	defer cancelSend()
	resp, err := cli.SendMessage(sendCtx, targetJID, waMsg, whatsmeow.SendRequestExtra{ID: msgID})
	if err != nil {
		return Reply{ID: cmd.ID, OK: false, Error: fmt.Sprintf("send failed: %v", err)}
	}
	return Reply{
		ID:        cmd.ID,
		OK:        true,
		MsgID:     string(msgID),
		ChatJID:   targetJID.ToNonAD().String(),
		Phone:     normPhone,
		Timestamp: resp.Timestamp.UTC().Format(time.RFC3339),
	}
}

// firstLID is the first of the given addresses on WhatsApp's hidden @lid
// server, as "<user>@lid", or "".
func firstLID(candidates ...types.JID) string {
	for _, candidate := range candidates {
		if candidate.Server == types.HiddenUserServer && candidate.User != "" {
			return candidate.ToNonAD().String()
		}
	}
	return ""
}

// lookupLID finds the @lid address of a "+<digits>" phone number: from the
// local mapping first, then by asking WhatsApp. "" when neither knows it.
func lookupLID(ctx context.Context, cli *whatsmeow.Client, phone string) string {
	pn := types.NewJID(strings.TrimPrefix(phone, "+"), types.DefaultUserServer)
	if cli.Store.LIDs != nil {
		if lid, err := cli.Store.LIDs.GetLIDForPN(ctx, pn); err == nil && lid.User != "" {
			return lid.ToNonAD().String()
		}
	}
	if !cli.IsConnected() {
		return ""
	}
	queryCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	infos, err := cli.GetUserInfo(queryCtx, []types.JID{pn})
	if err != nil {
		return ""
	}
	for jid, info := range infos {
		if jid.User == pn.User && info.LID.User != "" {
			return info.LID.ToNonAD().String()
		}
	}
	return ""
}

func extractContent(msg *waE2E.Message) (text, mediaKind, replyTo string) {
	if msg == nil {
		return "", "", ""
	}
	if c := msg.GetConversation(); c != "" {
		return c, "", ""
	}
	if ext := msg.GetExtendedTextMessage(); ext != nil {
		if ci := ext.GetContextInfo(); ci != nil {
			replyTo = ci.GetStanzaID()
		}
		return ext.GetText(), "", replyTo
	}
	if img := msg.GetImageMessage(); img != nil {
		if ci := img.GetContextInfo(); ci != nil {
			replyTo = ci.GetStanzaID()
		}
		return img.GetCaption(), "image", replyTo
	}
	if vid := msg.GetVideoMessage(); vid != nil {
		if ci := vid.GetContextInfo(); ci != nil {
			replyTo = ci.GetStanzaID()
		}
		return vid.GetCaption(), "video", replyTo
	}
	if doc := msg.GetDocumentMessage(); doc != nil {
		if ci := doc.GetContextInfo(); ci != nil {
			replyTo = ci.GetStanzaID()
		}
		caption := doc.GetCaption()
		if caption == "" && doc.GetFileName() != "" {
			caption = doc.GetFileName()
		}
		return caption, "document", replyTo
	}
	if aud := msg.GetAudioMessage(); aud != nil {
		if aud.GetPTT() {
			return "", "voice", ""
		}
		return "", "audio", ""
	}
	if msg.GetStickerMessage() != nil {
		return "", "sticker", ""
	}
	return "", "", ""
}

func parseTargetJID(raw string) (types.JID, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return types.EmptyJID, "", errors.New("recipient is empty")
	}
	if strings.Contains(trimmed, "@") {
		parsed, err := types.ParseJID(trimmed)
		if err != nil {
			return types.EmptyJID, "", fmt.Errorf("invalid JID: %w", err)
		}
		phone := ""
		if parsed.Server == types.DefaultUserServer {
			d := digitsOnly(parsed.User)
			if d != "" {
				phone = "+" + d
			}
		}
		return parsed.ToNonAD(), phone, nil
	}
	digits := digitsOnly(trimmed)
	if len(digits) < 7 || len(digits) > 15 {
		return types.EmptyJID, "", errors.New("phone number must have 7 to 15 digits with country code, e.g. +900001234567")
	}
	return types.NewJID(digits, types.DefaultUserServer), "+" + digits, nil
}

func digitsOnly(raw string) string {
	head := strings.SplitN(raw, "@", 2)[0]
	head = strings.SplitN(head, ":", 2)[0]
	var b strings.Builder
	for _, r := range head {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func main() {
	dbPath := flag.String("db", "", "Path to whatsmeow SQLite database file")
	autoConnect := flag.Bool("connect", false, "Connect automatically on start when a session is stored")
	flag.Parse()

	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "lore-whatsapp: -db <path> is required")
		os.Exit(2)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bridge, err := newBridge(ctx, *dbPath, os.Stdout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lore-whatsapp: %v\n", err)
		os.Exit(1)
	}

	bridge.emitState("disconnected")
	if *autoConnect {
		bridge.mu.Lock()
		hasSession := bridge.cli != nil && bridge.cli.Store != nil && bridge.cli.Store.ID != nil
		if hasSession {
			_ = bridge.connectLocked(ctx, false)
		}
		bridge.mu.Unlock()
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var cmd Command
		if err := json.Unmarshal([]byte(line), &cmd); err != nil {
			bridge.emit(Reply{OK: false, Error: "invalid JSON command"})
			continue
		}
		reply := bridge.handle(ctx, cmd)
		bridge.emit(reply)
	}

	bridge.mu.Lock()
	if bridge.cli != nil {
		bridge.cli.Disconnect()
	}
	bridge.mu.Unlock()
}
