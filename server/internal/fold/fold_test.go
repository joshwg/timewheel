package fold

import "testing"

func TestFold(t *testing.T) {
	same := [][2]string{
		{"Mow lawn", "  mOW LAWN "},
		{"École", "école"},
		{"Straße", "STRASSE"},
		{"ÆBLE", "æble"},
		{"ΟΔΟΣ", "οδος"},  // Greek, with the final sigma
		{"Café", "café"}, // composed or decomposed accent
		{"🌱 Water 💧", "🌱 WATER 💧"},
	}
	for _, p := range same {
		if !Equal(p[0], p[1]) {
			t.Errorf("%q and %q differ: %q, %q", p[0], p[1], Key(p[0]), Key(p[1]))
		}
	}
	for _, p := range [][2]string{{"Cafe", "Café"}, {"Mow", "Mow 2"}, {"💧", "💦"}} {
		if Equal(p[0], p[1]) {
			t.Errorf("%q and %q are the same", p[0], p[1])
		}
	}
	if !Contains("Weekly ÉCOLE run", "école") || !Contains("anything", "") || Contains("Mow", "mown") {
		t.Error("Contains")
	}
}
