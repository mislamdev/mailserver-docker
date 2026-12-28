package sieve

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const metaPrefix = "# DMS-API-AUTORESPONDER: "

// AutoResponderConfig describes a mailbox's vacation / out-of-office reply settings.
type AutoResponderConfig struct {
	Enabled   bool   `json:"enabled"`
	Subject   string `json:"subject,omitempty"`
	Body      string `json:"body,omitempty"`
	Days      int    `json:"days,omitempty"`
	StartDate string `json:"start_date,omitempty"` // YYYY-MM-DD
	EndDate   string `json:"end_date,omitempty"`   // YYYY-MM-DD
	ForwardTo string `json:"forward_to,omitempty"` // Optional forward-with-keep-copy target
	KeepCopy  bool   `json:"keep_copy,omitempty"`
}

// Validate checks AutoResponderConfig fields.
func (c *AutoResponderConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Subject) == "" {
		return errors.New("subject is required when autoresponder is enabled")
	}
	if strings.TrimSpace(c.Body) == "" {
		return errors.New("body is required when autoresponder is enabled")
	}
	if c.Days <= 0 {
		c.Days = 1
	}
	if c.Days > 30 {
		return errors.New("days must be between 1 and 30")
	}
	var start, end time.Time
	var err error
	if c.StartDate != "" {
		start, err = time.Parse("2006-01-02", c.StartDate)
		if err != nil {
			return errors.New("start_date must be YYYY-MM-DD")
		}
	}
	if c.EndDate != "" {
		end, err = time.Parse("2006-01-02", c.EndDate)
		if err != nil {
			return errors.New("end_date must be YYYY-MM-DD")
		}
	}
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		return errors.New("end_date must be on or after start_date")
	}
	return nil
}

// BuildAutoResponderScript generates a valid Dovecot Sieve script for vacation replies
// (and optional forwarding with keep-copy).
func BuildAutoResponderScript(email string, cfg AutoResponderConfig) (string, error) {
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	if !cfg.Enabled {
		return "", nil
	}

	metaJSON, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}

	requires := []string{`"vacation"`}
	if cfg.StartDate != "" || cfg.EndDate != "" {
		requires = append(requires, `"date"`, `"relational"`)
	}
	if cfg.ForwardTo != "" && cfg.KeepCopy {
		requires = append(requires, `"copy"`)
	}

	var sb strings.Builder
	sb.WriteString(metaPrefix + string(metaJSON) + "\n")
	sb.WriteString(fmt.Sprintf("require [%s];\n\n", strings.Join(requires, ", ")))

	if cfg.ForwardTo != "" {
		if cfg.KeepCopy {
			sb.WriteString(fmt.Sprintf("redirect :copy \"%s\";\n\n", escapeSieveString(cfg.ForwardTo)))
		} else {
			sb.WriteString(fmt.Sprintf("redirect \"%s\";\n\n", escapeSieveString(cfg.ForwardTo)))
		}
	}

	var conds []string
	if cfg.StartDate != "" {
		conds = append(conds, fmt.Sprintf(`currentdate :value "ge" "date" "%s"`, cfg.StartDate))
	}
	if cfg.EndDate != "" {
		conds = append(conds, fmt.Sprintf(`currentdate :value "le" "date" "%s"`, cfg.EndDate))
	}

	indent := ""
	if len(conds) > 0 {
		sb.WriteString(fmt.Sprintf("if allof(%s) {\n", strings.Join(conds, ", ")))
		indent = "  "
	}

	sb.WriteString(fmt.Sprintf("%svacation\n", indent))
	sb.WriteString(fmt.Sprintf("%s  :days %d\n", indent, cfg.Days))
	sb.WriteString(fmt.Sprintf("%s  :addresses [\"%s\"]\n", indent, escapeSieveString(email)))
	sb.WriteString(fmt.Sprintf("%s  :subject \"%s\"\n", indent, escapeSieveString(cfg.Subject)))
	sb.WriteString(fmt.Sprintf("%s  \"%s\";\n", indent, escapeSieveString(cfg.Body)))

	if len(conds) > 0 {
		sb.WriteString("}\n")
	}
	return sb.String(), nil
}

// ParseAutoResponderScript extracts AutoResponderConfig from a Sieve script generated
// by BuildAutoResponderScript. If the script exists without metadata, reports Enabled based on "vacation".
func ParseAutoResponderScript(script string) AutoResponderConfig {
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, metaPrefix) {
			var cfg AutoResponderConfig
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, metaPrefix)), &cfg); err == nil {
				return cfg
			}
		}
	}
	return AutoResponderConfig{
		Enabled: strings.Contains(script, "vacation"),
	}
}

func escapeSieveString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
