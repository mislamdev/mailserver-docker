package dms

import (
	"errors"
	"net"
	"regexp"
	"strings"
)

var (
	domainRegex   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	localRegex    = regexp.MustCompile(`^[a-zA-Z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+$`)
	quotaRegex    = regexp.MustCompile(`^(0|[1-9][0-9]*[kKmMgGtT]?)$`)
	selectorRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,61}[a-zA-Z0-9])?$`)
	queueIDRegex  = regexp.MustCompile(`^[A-Fa-f0-9]{6,32}$`)
)

// ValidateDomain checks RFC 1035 hostname/domain syntax and rejects unsafe characters.
func ValidateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	if len(d) < 3 || len(d) > 253 {
		return errors.New("domain length must be between 3 and 253 characters")
	}
	if !domainRegex.MatchString(d) {
		return errors.New("invalid domain format")
	}
	return nil
}

// ValidateEmail checks basic RFC 5322 email syntax and rejects control/shell characters.
func ValidateEmail(email string) error {
	e := strings.TrimSpace(email)
	if len(e) < 5 || len(e) > 254 || strings.ContainsAny(e, " \t\r\n|,;\"'\\") {
		return errors.New("invalid email address")
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || len(local) > 64 || !localRegex.MatchString(local) {
		return errors.New("invalid email local part")
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return errors.New("invalid dots in email local part")
	}
	return ValidateDomain(domain)
}

// ValidateQuota checks Dovecot quota strings (e.g. "0", "500M", "2G").
func ValidateQuota(quota string) error {
	q := strings.TrimSpace(quota)
	if q == "" {
		return nil
	}
	if !quotaRegex.MatchString(q) {
		return errors.New("invalid quota format (expected e.g. 500M, 2G, or 0)")
	}
	return nil
}

// ValidateSelector checks DKIM selector syntax.
func ValidateSelector(selector string) error {
	s := strings.TrimSpace(selector)
	if !selectorRegex.MatchString(s) {
		return errors.New("invalid DKIM selector")
	}
	return nil
}

// ValidateIPOrCIDR checks that value is a valid IPv4/IPv6 address or CIDR range.
func ValidateIPOrCIDR(value string) error {
	v := strings.TrimSpace(value)
	if net.ParseIP(v) != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return nil
	}
	return errors.New("invalid IP address or CIDR")
}

// ValidateQueueID checks Postfix queue ID format.
func ValidateQueueID(id string) error {
	if !queueIDRegex.MatchString(strings.TrimSpace(id)) {
		return errors.New("invalid Postfix queue ID")
	}
	return nil
}
