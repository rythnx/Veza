package email

import (
	"strings"
	"testing"
)

func TestRenderOTPEmail(t *testing.T) {
	html, err := renderOTPEmail("Alice", "849201", "registration")
	if err != nil {
		t.Fatalf("renderOTPEmail registration failed: %v", err)
	}

	if !strings.Contains(html, "849201") {
		t.Errorf("rendered email missing OTP code")
	}

	if !strings.Contains(html, "Alice") {
		t.Errorf("rendered email missing recipient name")
	}

	if !strings.Contains(html, "VEZA") {
		t.Errorf("rendered email missing VEZA branding")
	}

	// Password reset template
	htmlReset, err := renderOTPEmail("Bob", "123456", "password_reset")
	if err != nil {
		t.Fatalf("renderOTPEmail reset failed: %v", err)
	}

	if !strings.Contains(htmlReset, "123456") {
		t.Errorf("rendered email missing OTP code")
	}
	if !strings.Contains(htmlReset, "reset your VEZA password") {
		t.Errorf("rendered email missing reset action text")
	}
}
