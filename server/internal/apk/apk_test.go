package apk

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func offer(dir, content string) *Offer {
	return &Offer{Dir: dir, SHA256: sumOf(content), Log: log.New(io.Discard, "", 0)}
}

func TestOffersOnlyTheRightFile(t *testing.T) {
	dir := t.TempDir()
	if _, ok := (*Offer)(nil).Latest(); ok {
		t.Fatal("a nil offer has an app")
	}
	if _, ok := offer(dir, "new").Latest(); ok {
		t.Fatal("found an app in an empty directory")
	}
	write(t, dir, "timewheel-0.2.9.apk", "old")
	write(t, dir, "timewheel-0.2.10.apk", "new")
	write(t, dir, "timewheel-0.2.11.apk.part", "new")
	write(t, dir, "other-9.0.0.apk", "new")
	write(t, dir, "elsewhere", "new")
	// A link, which could point anywhere, and a directory are passed over.
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "timewheel-9.9.9.apk")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "timewheel-8.8.8.apk"), 0o700); err != nil {
		t.Fatal(err)
	}
	f, info, ok := offer(dir, "new").Open()
	if !ok || info.Version != "0.2.10" || info.Name != "timewheel-0.2.10.apk" || info.Size != 3 {
		t.Fatalf("got %+v", info)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "new" {
		t.Fatalf("content %q", b)
	}
	// Until the setting has the new one's hash, the old one stays on offer.
	if info, ok := offer(dir, "old").Latest(); !ok || info.Version != "0.2.9" {
		t.Fatalf("with the old hash: %+v", info)
	}
	if info, ok := offer(dir, "other").Latest(); ok {
		t.Fatalf("offers %+v, which has the wrong hash", info)
	}
	if _, ok := (&Offer{Dir: dir, Log: log.New(io.Discard, "", 0)}).Latest(); ok {
		t.Fatal("offers an app with no hash set")
	}
}

func TestChangedFileIsWithdrawn(t *testing.T) {
	dir := t.TempDir()
	o := offer(dir, "good")
	write(t, dir, "timewheel-1.0.0.apk", "good")
	if _, ok := o.Latest(); !ok {
		t.Fatal("not offered")
	}
	write(t, dir, "timewheel-1.0.0.apk", "evil") // the same size
	later := time.Now().Add(time.Second)
	if err := os.Chtimes(filepath.Join(dir, "timewheel-1.0.0.apk"), later, later); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.Latest(); ok {
		t.Fatal("a changed file is still offered")
	}
}
