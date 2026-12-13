// Package email sends transactional emails from VEZA via Gmail SMTP.
// Uses plain net/smtp — no external library required.
package email

import (
	"bytes"
	"fmt"
	"html/template"
	"net/smtp"
	"strings"
	"time"
)

// Mailer sends VEZA transactional emails.
type Mailer struct {
	host     string
	port     int
	user     string
	password string
	from     string
}

// NewMailer creates a Mailer. All fields must be non-empty for email to work.
func NewMailer(host string, port int, user, password, from string) *Mailer {
	return &Mailer{host: host, port: port, user: user, password: password, from: from}
}

// IsConfigured reports whether SMTP credentials are set.
func (m *Mailer) IsConfigured() bool {
	return m.host != "" && m.user != "" && m.password != ""
}

// SendOTP sends a styled OTP email.
func (m *Mailer) SendOTP(toEmail, toName, otp, purpose string) error {
	subjectMap := map[string]string{
		"registration":   "Verify your VEZA account",
		"password_reset": "Reset your VEZA password",
	}
	subject, ok := subjectMap[purpose]
	if !ok {
		subject = "Your VEZA verification code"
	}

	body, err := renderOTPEmail(toName, otp, purpose)
	if err != nil {
		return fmt.Errorf("email: render: %w", err)
	}

	return m.send(toEmail, subject, body)
}

func (m *Mailer) send(to, subject, htmlBody string) error {
	pwd := m.password
	if strings.Contains(m.host, "gmail") {
		pwd = strings.ReplaceAll(pwd, " ", "")
	}
	auth := smtp.PlainAuth("", m.user, pwd, m.host)

	msg := buildMIMEMessage(m.from, to, subject, htmlBody)

	addr := fmt.Sprintf("%s:%d", m.host, m.port)
	return dialAndSendSMTP(addr, m.host, auth, m.from, []string{to}, msg, 15*time.Second)
}

func buildMIMEMessage(from, to, subject, htmlBody string) []byte {
	var buf bytes.Buffer
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	buf.WriteString(fmt.Sprintf("From: VEZA <%s>\r\n", from))
	buf.WriteString(fmt.Sprintf("To: %s\r\n", to))
	buf.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	buf.WriteString("\r\n")
	buf.WriteString(htmlBody)
	return buf.Bytes()
}

// ─── Email templates ──────────────────────────────────────────────────────────

var otpTmpl = template.Must(template.New("otp").Parse(`<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VEZA</title>
<style>
  body { margin: 0; padding: 0; background: #0B0B0A; font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif; }
  .wrapper { max-width: 480px; margin: 48px auto; background: #161512; border-radius: 16px; overflow: hidden; }
  .header { background: #1A1814; padding: 32px; text-align: center; border-bottom: 1px solid #2A2520; }
  .brand { color: #C8B89A; font-size: 22px; font-weight: 700; letter-spacing: 0.04em; }
  .content { padding: 40px 36px; }
  .greeting { color: #F2EFE8; font-size: 16px; margin: 0 0 20px; }
  .msg { color: #9E9183; font-size: 14px; line-height: 1.6; margin: 0 0 32px; }
  .otp-box { background: #0B0B0A; border: 1px solid #2A2520; border-radius: 12px; padding: 24px; text-align: center; margin-bottom: 32px; }
  .otp-code { color: #C8B89A; font-size: 40px; font-weight: 700; letter-spacing: 0.18em; font-family: 'Courier New', monospace; }
  .otp-expiry { color: #6A6055; font-size: 12px; margin-top: 8px; }
  .footer { color: #4A4038; font-size: 12px; line-height: 1.6; padding: 0 36px 36px; }
  .footer a { color: #6A6055; }
</style>
</head>
<body>
<div class="wrapper">
  <div class="header">
    <div class="brand">VEZA</div>
  </div>
  <div class="content">
    <p class="greeting">Hello{{if .Name}}, {{.Name}}{{end}}.</p>
    <p class="msg">{{.ActionText}}</p>
    <div class="otp-box">
      <div class="otp-code">{{.OTP}}</div>
      <div class="otp-expiry">This code expires in 10 minutes.</div>
    </div>
    <p class="msg">If you did not request this, you can safely ignore this email. Do not share this code with anyone.</p>
  </div>
  <div class="footer">
    &copy; VEZA — A quieter place to talk.<br>
    This is an automated message. Please do not reply.
  </div>
</div>
</body>
</html>`))

type otpData struct {
	Name       string
	OTP        string
	ActionText string
}

func renderOTPEmail(name, otp, purpose string) (string, error) {
	actionMap := map[string]string{
		"registration":   "Enter the following code to verify your email address and activate your VEZA account:",
		"password_reset": "Enter the following code to reset your VEZA password:",
	}
	action := actionMap[purpose]
	if action == "" {
		action = "Enter the following code to complete your request:"
	}

	cleanName := strings.TrimSpace(name)
	var buf bytes.Buffer
	if err := otpTmpl.Execute(&buf, otpData{Name: cleanName, OTP: otp, ActionText: action}); err != nil {
		return "", err
	}
	return buf.String(), nil
}
