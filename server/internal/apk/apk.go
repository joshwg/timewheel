// Package apk finds the Android app the server offers for download: the
// newest timewheel-X.Y.Z.apk in the app directory (TIMEWHEEL_APP_DIR) whose
// SHA-256 is the one the administrator set (TIMEWHEEL_APP_SHA256).
// app/publish-apk.sh checks an APK and prints its SHA-256. Nothing else in
// the directory is ever served.
package apk

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Path is where the website serves the app; app/src/update.ts opens it.
const Path = "/app/timewheel.apk"

// File is an app package on offer.
type File struct {
	Name    string // "timewheel-0.2.4.apk"
	Version string // "0.2.4"
	Size    int64
	ModTime time.Time
}

// Offer is what the server may hand out. A nil Offer has nothing.
type Offer struct {
	Dir    string // where the files are
	SHA256 string // the only content to hand out, in lowercase hex
	Log    *log.Logger

	mu     sync.Mutex
	hashed map[string]hashed // by file name
}

// hashed is a file's SHA-256, good while its size and time stay the same.
type hashed struct {
	size int64
	mod  time.Time
	sum  string
}

var nameRE = regexp.MustCompile(`^timewheel-(\d{1,6})\.(\d{1,6})\.(\d{1,6})\.apk$`)

type candidate struct {
	name    string
	version [3]int
}

// Latest returns the app on offer; false when there is none.
func (o *Offer) Latest() (File, bool) {
	f, info, ok := o.Open()
	if !ok {
		return File{}, false
	}
	_ = f.Close()
	return info, true
}

// Open opens the app on offer, for reading from its start; false when
// there is none. The caller closes it. What it returns is the same open
// file that was checked, so putting another in its place can't slip in.
func (o *Offer) Open() (*os.File, File, bool) {
	if o == nil || o.Dir == "" || o.SHA256 == "" {
		return nil, File{}, false
	}
	for _, c := range o.candidates() {
		f, info, err := o.check(c.name)
		if err != nil {
			o.Log.Printf("android app: %s: %v", c.name, err)
			continue
		}
		if f == nil {
			continue // not the one
		}
		v := c.version
		return f, File{Name: c.name, Version: strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1]) + "." + strconv.Itoa(v[2]),
			Size: info.Size(), ModTime: info.ModTime()}, true
	}
	return nil, File{}, false
}

// candidates are the app packages in the directory, newest version first.
// Links and anything but plain files are passed over.
func (o *Offer) candidates() []candidate {
	entries, err := os.ReadDir(o.Dir)
	if err != nil {
		return nil
	}
	var out []candidate
	for _, e := range entries {
		m := nameRE.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		c := candidate{name: e.Name()}
		for i := range c.version {
			c.version[i], _ = strconv.Atoi(m[i+1]) // all digits
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].version, out[j].version
		for k := range a {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		return out[i].name < out[j].name
	})
	return out
}

// check opens the file called name if its SHA-256 is the right one, and
// returns nil if it isn't. The hash is worked out again only when the
// file's size or time changes.
func (o *Offer) check(name string) (*os.File, os.FileInfo, error) {
	f, err := os.Open(filepath.Join(o.Dir, name))
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	h, ok := o.hashed[name]
	if !ok || h.size != info.Size() || !h.mod.Equal(info.ModTime()) {
		sum := sha256.New()
		_, err := io.Copy(sum, f)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		h = hashed{size: info.Size(), mod: info.ModTime(), sum: hex.EncodeToString(sum.Sum(nil))}
		if o.hashed == nil {
			o.hashed = map[string]hashed{}
		}
		o.hashed[name] = h
		if h.sum == o.SHA256 {
			o.Log.Printf("android app: offering %s", name)
		} else {
			o.Log.Printf("android app: not offering %s: its SHA-256 is %s, not TIMEWHEEL_APP_SHA256", name, h.sum)
		}
	}
	if h.sum != o.SHA256 {
		_ = f.Close()
		return nil, nil, nil
	}
	return f, info, nil
}
