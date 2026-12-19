package web

import (
	"fmt"
	"strings"
	"time"
)

// zone is one choice in the time-zone pickers: its IANA name, a name
// people know it by, and the region it is listed under.
type zone struct{ Name, Label, Region string }

// zones are the choices offered: the ones a family in the Americas,
// Europe, Africa or Asia-Pacific is likely to need, west to east in each
// region. A saved zone that isn't here is still offered (see zoneGroups),
// and the API accepts any valid IANA name.
var zones = []zone{
	{"Pacific/Honolulu", "Honolulu (Hawaii)", "United States and Canada"},
	{"America/Anchorage", "Anchorage (Alaska)", "United States and Canada"},
	{"America/Los_Angeles", "Los Angeles, Vancouver (Pacific)", "United States and Canada"},
	{"America/Phoenix", "Phoenix (Arizona)", "United States and Canada"},
	{"America/Denver", "Denver, Edmonton (Mountain)", "United States and Canada"},
	{"America/Chicago", "Chicago, Winnipeg (Central)", "United States and Canada"},
	{"America/New_York", "New York, Toronto (Eastern)", "United States and Canada"},
	{"America/Halifax", "Halifax (Atlantic)", "United States and Canada"},
	{"America/St_Johns", "St. John's (Newfoundland)", "United States and Canada"},
	{"America/Mexico_City", "Mexico City", "Latin America"},
	{"America/Bogota", "Bogotá, Lima", "Latin America"},
	{"America/Sao_Paulo", "São Paulo", "Latin America"},
	{"America/Argentina/Buenos_Aires", "Buenos Aires", "Latin America"},
	{"Atlantic/Reykjavik", "Reykjavík", "Europe"},
	{"Europe/London", "London", "Europe"},
	{"Europe/Dublin", "Dublin", "Europe"},
	{"Europe/Lisbon", "Lisbon", "Europe"},
	{"Europe/Paris", "Paris", "Europe"},
	{"Europe/Berlin", "Berlin", "Europe"},
	{"Europe/Madrid", "Madrid", "Europe"},
	{"Europe/Rome", "Rome", "Europe"},
	{"Europe/Amsterdam", "Amsterdam", "Europe"},
	{"Europe/Stockholm", "Stockholm", "Europe"},
	{"Europe/Athens", "Athens", "Europe"},
	{"Europe/Helsinki", "Helsinki", "Europe"},
	{"Europe/Istanbul", "Istanbul", "Europe"},
	{"Europe/Moscow", "Moscow", "Europe"},
	{"Africa/Lagos", "Lagos", "Africa and Middle East"},
	{"Africa/Johannesburg", "Johannesburg", "Africa and Middle East"},
	{"Africa/Cairo", "Cairo", "Africa and Middle East"},
	{"Asia/Jerusalem", "Jerusalem", "Africa and Middle East"},
	{"Asia/Dubai", "Dubai", "Africa and Middle East"},
	{"Asia/Kolkata", "India", "Asia"},
	{"Asia/Bangkok", "Bangkok, Jakarta", "Asia"},
	{"Asia/Singapore", "Singapore", "Asia"},
	{"Asia/Hong_Kong", "Hong Kong", "Asia"},
	{"Asia/Shanghai", "China", "Asia"},
	{"Asia/Tokyo", "Tokyo", "Asia"},
	{"Asia/Seoul", "Seoul", "Asia"},
	{"Australia/Perth", "Perth", "Australia and Pacific"},
	{"Australia/Adelaide", "Adelaide", "Australia and Pacific"},
	{"Australia/Brisbane", "Brisbane", "Australia and Pacific"},
	{"Australia/Sydney", "Sydney, Melbourne", "Australia and Pacific"},
	{"Pacific/Auckland", "Auckland", "Australia and Pacific"},
	{"UTC", "Coordinated Universal Time", "Other"},
}

// zoneOption is one <option> of a time-zone picker.
type zoneOption struct {
	Name, Label string
	Selected    bool
}

// zoneGroup is one <optgroup>: a region's zones.
type zoneGroup struct {
	Region  string
	Options []zoneOption
}

// zoneGroups lays out the time-zone picker with current selected: every
// zone by region, each labeled with its offset from UTC right now. A
// current zone that isn't one of them comes first, so it stays chosen.
func zoneGroups(current string) []zoneGroup {
	now := time.Now()
	var out []zoneGroup
	found := false
	for _, z := range zones {
		if len(out) == 0 || out[len(out)-1].Region != z.Region {
			out = append(out, zoneGroup{Region: z.Region})
		}
		on := z.Name == current
		found = found || on
		g := &out[len(out)-1]
		g.Options = append(g.Options, zoneOption{Name: z.Name, Label: z.Label + " · " + utcOffset(z.Name, now), Selected: on})
	}
	if !found && current != "" {
		label := strings.ReplaceAll(current, "_", " ") + " · " + utcOffset(current, now)
		out = append([]zoneGroup{{Region: "Current", Options: []zoneOption{{Name: current, Label: label, Selected: true}}}}, out...)
	}
	return out
}

// utcOffset is zone name's offset from UTC at t: "UTC−5:00", "UTC+5:30",
// or "UTC" for none.
func utcOffset(name string, t time.Time) string {
	loc, err := time.LoadLocation(name)
	if err != nil {
		return "UTC"
	}
	_, secs := t.In(loc).Zone()
	if secs == 0 {
		return "UTC"
	}
	sign := "+"
	if secs < 0 {
		sign, secs = "−", -secs
	}
	return fmt.Sprintf("UTC%s%d:%02d", sign, secs/3600, secs%3600/60)
}
