package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type sslStatusResponse struct {
	Configured      bool     `json:"configured"`
	CertPath        string   `json:"cert_path"`
	KeyPath         string   `json:"key_path"`
	Subject         string   `json:"subject,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	SANs            []string `json:"sans,omitempty"`
	NotBefore       string   `json:"not_before,omitempty"`
	NotAfter        string   `json:"not_after,omitempty"`
	DaysRemaining   int      `json:"days_remaining"`
	IsSelfSigned    bool     `json:"is_self_signed"`
	KeyMatches      bool     `json:"key_matches"`
	PostfixTLSLevel string   `json:"postfix_tls_level,omitempty"`
	PostfixChain    string   `json:"postfix_tls_chain,omitempty"`
	DMSActiveTLS    bool     `json:"dms_active_tls"`
	Warning         string   `json:"warning,omitempty"`
}

func (s *Server) handleGetSSLStatus(w http.ResponseWriter, r *http.Request) {
	certPath := filepath.Join(s.Cfg.SSLDir, "fullchain.pem")
	keyPath := filepath.Join(s.Cfg.SSLDir, "privkey.pem")

	resp := sslStatusResponse{
		CertPath: certPath,
		KeyPath:  keyPath,
	}

	// Check live Postfix TLS state inside mailserver
	if s.Exec != nil {
		if res, err := s.Exec.Exec(r.Context(), []string{"postconf", "-h", "smtpd_tls_security_level"}); err == nil && res.ExitCode == 0 {
			resp.PostfixTLSLevel = strings.TrimSpace(res.Stdout)
		}
		if res, err := s.Exec.Exec(r.Context(), []string{"postconf", "-h", "smtpd_tls_chain_files"}); err == nil && res.ExitCode == 0 {
			resp.PostfixChain = strings.TrimSpace(res.Stdout)
		}
		resp.DMSActiveTLS = resp.PostfixTLSLevel != "" && resp.PostfixTLSLevel != "none" && !strings.Contains(resp.PostfixChain, "snakeoil")
	}

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr != nil || keyErr != nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		resp.Warning = "No certificate found in SSL_CERT_DIR. Push your 1Panel certificate to SSL_CERT_DIR or upload/generate one below."
		writeJSON(w, http.StatusOK, resp)
		return
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		resp.Warning = "fullchain.pem is not valid PEM"
		writeJSON(w, http.StatusOK, resp)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		resp.Warning = "failed to parse certificate: " + err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}

	resp.Configured = true
	resp.Subject = cert.Subject.CommonName
	resp.Issuer = cert.Issuer.CommonName
	resp.SANs = cert.DNSNames
	resp.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	resp.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	resp.DaysRemaining = int(time.Until(cert.NotAfter).Hours() / 24)
	resp.IsSelfSigned = cert.Issuer.String() == cert.Subject.String()

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
		resp.KeyMatches = true
	} else {
		resp.Warning = "Certificate and private key do not match: " + err.Error()
	}

	if resp.Configured && resp.KeyMatches && s.Exec != nil && !resp.DMSActiveTLS {
		resp.Warning = "Certificate files exist, but mailserver is not using them yet (DMS_SSL_TYPE may be 'none' or container needs --force-recreate)."
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUploadSSL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FullchainPEM string `json:"fullchain_pem"`
		PrivkeyPEM   string `json:"privkey_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	certBytes := []byte(strings.TrimSpace(req.FullchainPEM) + "\n")
	keyBytes := []byte(strings.TrimSpace(req.PrivkeyPEM) + "\n")

	if _, err := tls.X509KeyPair(certBytes, keyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_keypair", "invalid certificate or mismatched private key: "+err.Error())
		return
	}

	if err := writeCertPairAtomically(s.Cfg.SSLDir, certBytes, keyBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "ssl_write_failed", err.Error())
		return
	}

	s.handleGetSSLStatus(w, r)
}

func (s *Server) handleGenerateSelfSignedSSL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domains []string `json:"domains"`
		Days    int      `json:"days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.Days <= 0 || req.Days > 825 {
		req.Days = 365
	}
	sans := []string{s.Cfg.DMSFQDN}
	for _, d := range req.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && d != s.Cfg.DMSFQDN {
			sans = append(sans, d)
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "keygen_failed", err.Error())
		return
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, _ := rand.Int(rand.Reader, serialLimit)
	now := time.Now().UTC()

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   s.Cfg.DMSFQDN,
			Organization: []string{"Mail Control Server"},
		},
		DNSNames:              sans,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(req.Days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cert_sign_failed", err.Error())
		return
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key_marshal_failed", err.Error())
		return
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeCertPairAtomically(s.Cfg.SSLDir, certPEM, keyPEM); err != nil {
		writeError(w, http.StatusInternalServerError, "ssl_write_failed", err.Error())
		return
	}

	s.handleGetSSLStatus(w, r)
}

func writeCertPairAtomically(dir string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	writeOne := func(name string, data []byte, perm os.FileMode) error {
		tmp, err := os.CreateTemp(dir, ".ssl-tmp-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		_ = tmp.Chmod(perm)
		_ = tmp.Sync()
		_ = tmp.Close()
		return os.Rename(tmpName, filepath.Join(dir, name))
	}
	if err := writeOne("privkey.pem", keyPEM, 0o600); err != nil {
		return err
	}
	return writeOne("fullchain.pem", certPEM, 0o644)
}
