package autoconfig

import (
	"fmt"
	"html"
	"strings"
)

// MTASTSPolicy returns a valid RFC 8461 MTA-STS policy text file.
func MTASTSPolicy(mailFQDN, mode string, maxAge int) string {
	if mode != "enforce" && mode != "testing" && mode != "none" {
		mode = "testing"
	}
	if maxAge <= 0 {
		maxAge = 604800
	}
	return fmt.Sprintf("version: STSv1\nmode: %s\nmx: %s\nmax_age: %d\n", mode, strings.ToLower(mailFQDN), maxAge)
}

// MozillaAutoconfigXML generates Mozilla Thunderbird / K-9 / FairEmail autoconfig XML.
func MozillaAutoconfigXML(domain, mailFQDN string) string {
	d := html.EscapeString(strings.ToLower(domain))
	fqdn := html.EscapeString(strings.ToLower(mailFQDN))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="%s">
    <domain>%s</domain>
    <displayName>%s Mail</displayName>
    <displayShortName>%s</displayShortName>
    <incomingServer type="imap">
      <hostname>%s</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>%s</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>%s</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>%s</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
`, d, d, d, d, fqdn, fqdn, fqdn, fqdn)
}

// MicrosoftAutodiscoverXML generates Microsoft Outlook Autodiscover response XML.
func MicrosoftAutodiscoverXML(email, mailFQDN string) string {
	e := html.EscapeString(strings.ToLower(email))
	fqdn := html.EscapeString(strings.ToLower(mailFQDN))
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server>%s</Server>
        <Port>993</Port>
        <LoginName>%s</LoginName>
        <DomainRequired>off</DomainRequired>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>%s</Server>
        <Port>465</Port>
        <LoginName>%s</LoginName>
        <DomainRequired>off</DomainRequired>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <AuthRequired>on</AuthRequired>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
`, fqdn, e, fqdn, e)
}

// AppleMobileConfig generates an Apple Mail (.mobileconfig) profile for iOS & macOS.
func AppleMobileConfig(email, mailFQDN string) string {
	e := html.EscapeString(strings.ToLower(email))
	_, domain, _ := strings.Cut(e, "@")
	fqdn := html.EscapeString(strings.ToLower(mailFQDN))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>EmailAccountDescription</key>
      <string>%s</string>
      <key>EmailAccountName</key>
      <string>%s</string>
      <key>EmailAccountType</key>
      <string>EmailTypeIMAP</string>
      <key>EmailAddress</key>
      <string>%s</string>
      <key>IncomingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>IncomingMailServerHostName</key>
      <string>%s</string>
      <key>IncomingMailServerPortNumber</key>
      <integer>993</integer>
      <key>IncomingMailServerUseSSL</key>
      <true/>
      <key>IncomingMailServerUsername</key>
      <string>%s</string>
      <key>OutgoingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>OutgoingMailServerHostName</key>
      <string>%s</string>
      <key>OutgoingMailServerPortNumber</key>
      <integer>465</integer>
      <key>OutgoingMailServerUseSSL</key>
      <true/>
      <key>OutgoingMailServerUsername</key>
      <string>%s</string>
      <key>OutgoingPasswordSameAsIncomingPassword</key>
      <true/>
      <key>PayloadDescription</key>
      <string>Configures email account %s</string>
      <key>PayloadDisplayName</key>
      <string>%s Mail</string>
      <key>PayloadIdentifier</key>
      <string>com.mailserver.profile.%s.account</string>
      <key>PayloadType</key>
      <string>com.apple.mail.managed</string>
      <key>PayloadUUID</key>
      <string>11111111-2222-3333-4444-555555555555</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>%s Mail Setup</string>
  <key>PayloadIdentifier</key>
  <string>com.mailserver.profile.%s</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, e, e, e, fqdn, e, fqdn, e, e, domain, domain, domain, domain)
}
