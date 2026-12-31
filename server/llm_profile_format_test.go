package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestValidateLLMProfileFormat(t *testing.T) {
	cases := []struct {
		name    string
		profile db.LLMProfile
		wantErr bool
	}{
		{
			name:    "openai format against Gemini endpoint is rejected",
			profile: db.LLMProfile{Format: "openai", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai"},
			wantErr: true,
		},
		{
			name:    "native gemini format against Gemini endpoint is allowed",
			profile: db.LLMProfile{Format: "gemini", BaseURL: "https://generativelanguage.googleapis.com/v1beta"},
		},
		{
			name:    "openai format against other endpoint is allowed",
			profile: db.LLMProfile{Format: "openai", BaseURL: "https://api.openai.com/v1"},
		},
		{
			name:    "Gemini hostname in another endpoint's path is allowed",
			profile: db.LLMProfile{Format: "openai", BaseURL: "https://example.com/generativelanguage.googleapis.com"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLLMProfileFormat(&tc.profile)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateLLMProfileFormat() err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}
