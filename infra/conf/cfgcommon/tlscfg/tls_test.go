package tlscfg

import (
	gotls "crypto/tls"
	"encoding/json"
	"testing"

	"github.com/exclavenetwork/exclave-core/v5/transport/internet/tls"
)

func TestTLSConfigResumptionAndCurvePreferences(t *testing.T) {
	raw := `{
		"serverName": "example.test",
		"enableSessionResumption": true,
		"curvePreferences": ["SecP384r1MLKEM1024", "X25519MLKEM768", "P384"]
	}`
	var cfg TLSConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	msg, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	built := msg.(*tls.Config)
	if !built.EnableSessionResumption {
		t.Fatalf("EnableSessionResumption = false, want true")
	}
	want := []uint32{
		uint32(gotls.SecP384r1MLKEM1024),
		uint32(gotls.X25519MLKEM768),
		uint32(gotls.CurveP384),
	}
	if len(built.CurvePreferences) != len(want) {
		t.Fatalf("CurvePreferences len = %d, want %d", len(built.CurvePreferences), len(want))
	}
	for i := range want {
		if built.CurvePreferences[i] != want[i] {
			t.Errorf("CurvePreferences[%d] = %d, want %d", i, built.CurvePreferences[i], want[i])
		}
	}

	bad := TLSConfig{CurvePreferences: []string{"NotACurve"}}
	if _, err := bad.Build(); err == nil {
		t.Fatalf("expected error for unknown curve preference")
	}
}
