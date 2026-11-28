package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ANSI color codes
const (
	ColorReset  = "\033[0m"
	ColorBold   = "\033[1m"
	ColorDim    = "\033[2m"
	ColorGold   = "\033[38;2;200;184;154m"
	ColorIvory  = "\033[38;2;242;239;232m"
	ColorGray   = "\033[38;2;130;126;118m"
	ColorGreen  = "\033[38;2;52;199;89m"
	ColorRed    = "\033[38;2;255;69;58m"
	ColorYellow = "\033[38;2;255;204;0m"
	ColorCyan   = "\033[38;2;90;200;250m"
)

// PrintBanner outputs the stylized VEZA boxed header.
func PrintBanner() {
	fmt.Println()
	fmt.Printf("%s%s╔══════════════════════════════════════════════════════╗%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s║                                                      ║%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s║                  VEZA SETUP WIZARD                   ║%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s║                                                      ║%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s║              Initial Configuration                   ║%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s║                                                      ║%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Printf("%s%s╚══════════════════════════════════════════════════════╝%s\n", ColorBold, ColorGold, ColorReset)
	fmt.Println()
	fmt.Printf("%sWelcome to VEZA!%s\n\n", ColorBold, ColorReset)
	fmt.Printf("%sLet's configure your application.%s\n", ColorIvory, ColorReset)
	fmt.Printf("%sThis should only take a few minutes.%s\n\n", ColorGray, ColorReset)
}

// PrintSection outputs a clean visual section header.
func PrintSection(title string) {
	fmt.Println()
	fmt.Printf("%s%s─── %s ──────────────────────────────────────────%s\n", ColorBold, ColorGold, title, ColorReset)
	fmt.Println()
}

// PrintStep displays the current step indicator.
func PrintStep(current, total int, title string) {
	fmt.Println()
	fmt.Printf("%s%s[%d/%d] %s%s\n", ColorBold, ColorCyan, current, total, title, ColorReset)
}

// PrintSuccess outputs a success confirmation.
func PrintSuccess(msg string) {
	fmt.Printf("  %s%s✓%s %s\n", ColorBold, ColorGreen, ColorReset, msg)
}

// PrintWarning outputs a warning message.
func PrintWarning(msg string) {
	fmt.Printf("  %s%s!%s %s%s%s\n", ColorBold, ColorYellow, ColorReset, ColorYellow, msg, ColorReset)
}

// PrintError outputs an error alert.
func PrintError(msg string) {
	fmt.Printf("  %s%s✗%s %s%s%s\n", ColorBold, ColorRed, ColorReset, ColorRed, msg, ColorReset)
}

// PrintInfo outputs an indented explanatory note.
func PrintInfo(msg string) {
	fmt.Printf("    %s%s%s\n", ColorGray, msg, ColorReset)
}

// Prompt asks the user for a text string, displaying an optional default.
func Prompt(reader *bufio.Reader, label, defaultVal string) string {
	if defaultVal != "" {
		fmt.Printf("%s? %s%s %s[%s]%s: ", ColorBold, label, ColorReset, ColorGray, defaultVal, ColorReset)
	} else {
		fmt.Printf("%s? %s%s: ", ColorBold, label, ColorReset)
	}

	input, err := reader.ReadString('\n')
	if err != nil {
		return defaultVal
	}
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return defaultVal
	}
	return trimmed
}

// PromptSecret reads a password/secret without echoing characters to screen.
func PromptSecret(reader *bufio.Reader, label string) string {
	fmt.Printf("%s? %s%s: ", ColorBold, label, ColorReset)

	// Try disabling terminal echo via stty (POSIX standard)
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	hasDisabledEcho := (cmd.Run() == nil)

	if hasDisabledEcho {
		defer func() {
			restoreCmd := exec.Command("stty", "echo")
			restoreCmd.Stdin = os.Stdin
			_ = restoreCmd.Run()
			fmt.Println()
		}()
	}

	input, err := reader.ReadString('\n')
	if !hasDisabledEcho {
		fmt.Println()
	}
	if err != nil {
		return ""
	}
	return strings.TrimSpace(input)
}

// PromptSelect presents a numbered menu and returns the selected index (0-based).
func PromptSelect(reader *bufio.Reader, title string, options []string, defaultIdx int) int {
	fmt.Println()
	fmt.Printf("%s? %s%s\n\n", ColorBold, title, ColorReset)

	for i, opt := range options {
		if i == defaultIdx {
			fmt.Printf("  %s%s❯ %d. %s%s\n", ColorBold, ColorGold, i+1, opt, ColorReset)
		} else {
			fmt.Printf("    %d. %s\n", i+1, opt)
		}
	}
	fmt.Println()

	for {
		defaultStr := strconv.Itoa(defaultIdx + 1)
		fmt.Printf("%sSelect an option [1-%d]%s %s[%s]%s: ", ColorBold, len(options), ColorReset, ColorGray, defaultStr, ColorReset)
		input, err := reader.ReadString('\n')
		if err != nil {
			return defaultIdx
		}
		trimmed := strings.TrimSpace(input)
		if trimmed == "" {
			return defaultIdx
		}

		num, err := strconv.Atoi(trimmed)
		if err == nil && num >= 1 && num <= len(options) {
			return num - 1
		}
		PrintWarning(fmt.Sprintf("Please enter a number between 1 and %d", len(options)))
	}
}

// PromptConfirm asks a simple yes/no question, defaulting to true or false.
func PromptConfirm(reader *bufio.Reader, question string, defaultYes bool) bool {
	defaultHint := "Y/n"
	if !defaultYes {
		defaultHint = "y/N"
	}
	fmt.Printf("%s? %s%s %s[%s]%s: ", ColorBold, question, ColorReset, ColorGray, defaultHint, ColorReset)
	input, err := reader.ReadString('\n')
	if err != nil {
		return defaultYes
	}
	trimmed := strings.ToLower(strings.TrimSpace(input))
	if trimmed == "" {
		return defaultYes
	}
	return trimmed == "y" || trimmed == "yes"
}

// PrintErrorDialog displays a structured troubleshooting box.
func PrintErrorDialog(problem, possibleFix string) {
	fmt.Println()
	fmt.Printf("%s%s╔══════════════════════════════════════════════════════════════════╗%s\n", ColorBold, ColorRed, ColorReset)
	fmt.Printf("%s%s║ Google Drive Verification Failed                                 ║%s\n", ColorBold, ColorRed, ColorReset)
	fmt.Printf("%s%s╚══════════════════════════════════════════════════════════════════╝%s\n", ColorBold, ColorRed, ColorReset)
	fmt.Println()
	fmt.Printf("%sProblem:%s\n", ColorBold, ColorReset)
	fmt.Printf("  %s%s%s\n\n", ColorRed, problem, ColorReset)
	fmt.Printf("%sPossible Fix:%s\n", ColorBold, ColorReset)
	fmt.Printf("  %s%s%s\n\n", ColorYellow, possibleFix, ColorReset)
	fmt.Printf("%sYour existing configuration has been preserved.%s\n\n", ColorGray, ColorReset)
}
